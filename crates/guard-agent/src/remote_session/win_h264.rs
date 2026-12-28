//! Hardware-accelerated H.264 encoder using Windows Media Foundation (`IMFTransform`).
//!
//! Works on integrated GPUs (Intel Quick Sync, AMD VCN, Qualcomm Adreno) and dedicated GPUs
//! (NVIDIA NVENC, AMD, Intel Arc) without requiring any vendor SDKs or external binaries.
//! Callers fall back transparently to software `openh264` when no hardware MFT is available
//! (e.g. VMs, basic display adapters, older CPUs) or if a runtime GPU/driver error occurs.

use std::mem::ManuallyDrop;
use std::time::{Duration, Instant};
use windows::core::{Interface, GUID, PWSTR};
use windows::Win32::Foundation::{E_NOTIMPL, HMODULE, RPC_E_CHANGED_MODE};
use windows::Win32::Graphics::Direct3D::{
    D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL_10_0, D3D_FEATURE_LEVEL_10_1,
    D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_11_1,
};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11Multithread, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
    D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_SDK_VERSION,
};
use windows::Win32::Media::MediaFoundation::{
    eAVEncCommonRateControlMode_CBR, eAVEncH264VProfile_Base, ICodecAPI, IMFActivate,
    IMFDXGIDeviceManager, IMFMediaBuffer, IMFMediaEventGenerator, IMFSample, IMFTransform,
    MFCreateDXGIDeviceManager, MFCreateMediaType, MFCreateMemoryBuffer, MFCreateSample,
    MFShutdown, MFStartup, MFTEnumEx, MFMediaType_Video, MFSampleExtension_CleanPoint,
    MFSTARTUP_NOSOCKET, MFVideoFormat_H264, MFVideoFormat_NV12, MFVideoInterlace_Progressive,
    MF_E_NO_EVENTS_AVAILABLE, MF_E_TRANSFORM_NEED_MORE_INPUT, MF_E_TRANSFORM_STREAM_CHANGE,
    MF_EVENT_FLAG_NO_WAIT, MF_MT_AVG_BITRATE, MF_MT_DEFAULT_STRIDE, MF_MT_FRAME_RATE,
    MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE, MF_MT_MPEG2_PROFILE,
    MF_MT_SUBTYPE, MF_SA_D3D11_AWARE, MF_TRANSFORM_ASYNC, MF_TRANSFORM_ASYNC_UNLOCK, MF_VERSION,
    MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_SORTANDFILTER,
    MFT_FRIENDLY_NAME_Attribute, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
    MFT_MESSAGE_NOTIFY_END_OF_STREAM, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
    MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_DATA_BUFFER, MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES,
    MFT_OUTPUT_STREAM_PROVIDES_SAMPLES, MFT_REGISTER_TYPE_INFO, METransformHaveOutput,
    METransformNeedInput,
};
use windows::Win32::System::Com::{
    CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_MULTITHREADED,
};
use windows::Win32::System::Variant::VARIANT;

// Standard CodecAPI property GUIDs (from Windows SDK `codecapi.h`).
const CODECAPI_AV_ENC_COMMON_RATE_CONTROL_MODE: GUID =
    GUID::from_u128(0x1c0608e9_370c_4710_8a58_cb6181c42423);
const CODECAPI_AV_ENC_COMMON_MEAN_BIT_RATE: GUID =
    GUID::from_u128(0xf7222374_2144_4815_b550_a37f8e12ee52);
const CODECAPI_AV_LOW_LATENCY_MODE: GUID =
    GUID::from_u128(0x9c27891a_ed7a_40e1_88e8_b22727a024ee);
const CODECAPI_AV_ENC_MPV_GOP_SIZE: GUID =
    GUID::from_u128(0x95f31b26_95a4_41aa_9303_246a7fc6eef1);
const CODECAPI_AV_ENC_MPV_DEFAULT_B_PICTURE_COUNT: GUID =
    GUID::from_u128(0x8d390aac_dc5c_4200_b57f_814d04babab2);
const CODECAPI_AV_ENC_H264_CABAC_ENABLE: GUID =
    GUID::from_u128(0xee6cad62_d305_4248_a50e_e1b255f7caf8);
const CODECAPI_AV_ENC_VIDEO_FORCE_KEY_FRAME: GUID =
    GUID::from_u128(0x398c1b98_8353_475a_9ef2_8f265d260345);

const ASYNC_POLL_TIMEOUT: Duration = Duration::from_millis(500);

/// Pixel layout of the captured frame passed to [`MfH264Encoder::encode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputPixelLayout {
    Bgra,
    Rgba,
}

struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init() -> Result<Self, String> {
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr.is_ok() {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(format!("CoInitializeEx failed: {:?}", hr))
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe { CoUninitialize() };
        }
    }
}

struct MfGuard;

impl MfGuard {
    fn init() -> Result<Self, String> {
        unsafe { MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET) }
            .map_err(|e| format!("MFStartup failed: {}", e))?;
        Ok(Self)
    }
}

impl Drop for MfGuard {
    fn drop(&mut self) {
        let _ = unsafe { MFShutdown() };
    }
}

/// Hardware-accelerated Media Foundation H.264 encoder.
///
/// Field drop order is intentional: COM interfaces are released before `MFShutdown` and
/// `CoUninitialize`.
pub struct MfH264Encoder {
    name: String,
    width: u32,
    height: u32,
    fps: u32,
    in_stream_id: u32,
    out_stream_id: u32,
    is_async: bool,
    provides_output_samples: bool,
    output_buf_min_size: u32,
    pending_need_input: usize,
    nv12_buf: Vec<u8>,
    codec_api: Option<ICodecAPI>,
    event_gen: Option<IMFMediaEventGenerator>,
    transform: IMFTransform,
    _dxgi_manager: Option<IMFDXGIDeviceManager>,
    _d3d_device: Option<ID3D11Device>,
    activate: IMFActivate,
    _mf: MfGuard,
    _com: ComGuard,
}

impl Drop for MfH264Encoder {
    fn drop(&mut self) {
        unsafe {
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
            let _ = self.activate.ShutdownObject();
        }
    }
}

impl MfH264Encoder {
    /// Attempt to initialize a Windows Media Foundation hardware H.264 encoder.
    pub fn new(width: u32, height: u32, quality: u8, fps: u8) -> Result<Self, String> {
        if width < 16 || height < 16 || (width & 1) != 0 || (height & 1) != 0 {
            return Err(format!(
                "Invalid H.264 dimensions {}x{} (must be even and >= 16)",
                width, height
            ));
        }

        let com = ComGuard::init()?;
        let mf = MfGuard::init()?;

        let output_info = MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: MFVideoFormat_H264,
        };

        let mut activates_ptr: *mut Option<IMFActivate> = std::ptr::null_mut();
        let mut count: u32 = 0;
        unsafe {
            MFTEnumEx(
                MFT_CATEGORY_VIDEO_ENCODER,
                MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
                None,
                Some(&output_info),
                &mut activates_ptr,
                &mut count,
            )
        }
        .map_err(|e| format!("MFTEnumEx(H.264 HW) failed: {}", e))?;

        if count == 0 || activates_ptr.is_null() {
            if !activates_ptr.is_null() {
                unsafe { CoTaskMemFree(Some(activates_ptr as *const _)) };
            }
            return Err("No hardware H.264 Media Foundation encoder available".to_string());
        }

        // Take ownership of all IMFActivate pointers and free the COM array immediately.
        let mut activates: Vec<IMFActivate> = Vec::with_capacity(count as usize);
        unsafe {
            let slice = std::slice::from_raw_parts_mut(activates_ptr, count as usize);
            for slot in slice.iter_mut() {
                if let Some(act) = slot.take() {
                    activates.push(act);
                }
            }
            CoTaskMemFree(Some(activates_ptr as *const _));
        }

        if activates.is_empty() {
            return Err("MFTEnumEx returned no valid hardware H.264 activators".to_string());
        }

        let mut guards = Some((com, mf));
        let mut last_err = String::from("No usable hardware H.264 MFT");
        for activate in activates {
            let Some((c, m)) = guards.take() else {
                break;
            };
            let friendly = read_friendly_name(&activate);
            match try_init_mft(activate, &friendly, width, height, quality, fps, c, m) {
                Ok(enc) => return Ok(enc),
                Err((err, returned_com, returned_mf)) => {
                    tracing::debug!(
                        encoder = %friendly,
                        error = %err,
                        "Hardware H.264 MFT candidate failed, trying next"
                    );
                    last_err = format!("{}: {}", friendly, err);
                    guards = Some((returned_com, returned_mf));
                }
            }
        }

        Err(last_err)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Encode one BGRA/RGBA frame into Annex-B H.264 NAL units written into `out_nal`.
    ///
    /// Returns `Ok(Some(is_keyframe))` when an encoded frame was produced, `Ok(None)` if the
    /// hardware pipeline requested an additional priming frame before emitting output, or `Err`
    /// if the hardware encoder failed (caller should fall back to software `openh264`).
    pub fn encode(
        &mut self,
        pixels: &[u8],
        layout: InputPixelLayout,
        pts_ms: u64,
        force_keyframe: bool,
        out_nal: &mut Vec<u8>,
    ) -> Result<Option<bool>, String> {
        let w = self.width as usize;
        let h = self.height as usize;
        let expected_rgba = w * h * 4;
        if pixels.len() < expected_rgba {
            return Err(format!(
                "Pixel buffer too small: {} < {}",
                pixels.len(),
                expected_rgba
            ));
        }

        rgba_or_bgra_to_nv12(pixels, self.width, self.height, layout, &mut self.nv12_buf);

        let sample = create_nv12_sample(&self.nv12_buf, pts_ms, self.fps)?;

        if force_keyframe {
            if let Some(ref api) = self.codec_api {
                let val = VARIANT::from(1u32);
                let _ = unsafe { api.SetValue(&CODECAPI_AV_ENC_VIDEO_FORCE_KEY_FRAME, &val) };
            }
        }

        out_nal.clear();

        if self.is_async {
            self.encode_async(&sample, out_nal)
        } else {
            self.encode_sync(&sample, out_nal)
        }
    }

    fn encode_sync(
        &mut self,
        sample: &IMFSample,
        out_nal: &mut Vec<u8>,
    ) -> Result<Option<bool>, String> {
        unsafe { self.transform.ProcessInput(self.in_stream_id, sample, 0) }
            .map_err(|e| format!("Sync MFT ProcessInput failed: {}", e))?;
        self.drain_output(out_nal)
    }

    fn encode_async(
        &mut self,
        sample: &IMFSample,
        out_nal: &mut Vec<u8>,
    ) -> Result<Option<bool>, String> {
        let deadline = Instant::now() + ASYNC_POLL_TIMEOUT;

        // 1. Wait for METransformNeedInput (or use a previously banked token).
        while self.pending_need_input == 0 {
            if Instant::now() >= deadline {
                return Err("Timed out waiting for hardware MFT METransformNeedInput".to_string());
            }
            match self.poll_next_event()? {
                Some(ev_type) if ev_type == METransformNeedInput.0 as u32 => {
                    self.pending_need_input += 1;
                }
                Some(ev_type) if ev_type == METransformHaveOutput.0 as u32 => {
                    // Drain any stale output so the MFT can request more input.
                    let mut discard = Vec::new();
                    let _ = self.drain_output(&mut discard);
                }
                Some(_) => {}
                None => std::thread::sleep(Duration::from_millis(1)),
            }
        }

        self.pending_need_input -= 1;
        unsafe { self.transform.ProcessInput(self.in_stream_id, sample, 0) }
            .map_err(|e| format!("Async MFT ProcessInput failed: {}", e))?;

        // 2. Wait for METransformHaveOutput (while banking any extra METransformNeedInput).
        let out_deadline = Instant::now() + ASYNC_POLL_TIMEOUT;
        let mut extra_inputs_requested = 0usize;
        loop {
            if Instant::now() >= out_deadline {
                return Err("Timed out waiting for hardware MFT METransformHaveOutput".to_string());
            }
            match self.poll_next_event()? {
                Some(ev_type) if ev_type == METransformHaveOutput.0 as u32 => {
                    return self.drain_output(out_nal);
                }
                Some(ev_type) if ev_type == METransformNeedInput.0 as u32 => {
                    self.pending_need_input += 1;
                    extra_inputs_requested += 1;
                    // Some hardware encoders require 1-2 priming frames before first output.
                    if extra_inputs_requested >= 1 {
                        return Ok(None);
                    }
                }
                Some(_) => {}
                None => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    }

    fn poll_next_event(&self) -> Result<Option<u32>, String> {
        let Some(ref ev_gen) = self.event_gen else {
            return Err("Async MFT missing IMFMediaEventGenerator".to_string());
        };
        match unsafe { ev_gen.GetEvent(MF_EVENT_FLAG_NO_WAIT) } {
            Ok(ev) => {
                let ev_type = unsafe { ev.GetType() }
                    .map_err(|e| format!("IMFMediaEvent::GetType failed: {}", e))?;
                Ok(Some(ev_type))
            }
            Err(e) if e.code() == MF_E_NO_EVENTS_AVAILABLE => Ok(None),
            Err(e) => Err(format!("IMFMediaEventGenerator::GetEvent failed: {}", e)),
        }
    }

    fn drain_output(&mut self, out_nal: &mut Vec<u8>) -> Result<Option<bool>, String> {
        for attempt in 0..2 {
            let caller_sample = if self.provides_output_samples {
                None
            } else {
                Some(create_empty_sample(
                    self.output_buf_min_size
                        .max(self.width * self.height),
                )?)
            };

            let mut buffers = [MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: self.out_stream_id,
                pSample: ManuallyDrop::new(caller_sample),
                dwStatus: 0,
                pEvents: ManuallyDrop::new(None),
            }];
            let mut status: u32 = 0;

            let res = unsafe { self.transform.ProcessOutput(0, &mut buffers, &mut status) };

            // Take ownership back from ManuallyDrop so COM refs are always released.
            let out_sample = unsafe { ManuallyDrop::take(&mut buffers[0].pSample) };
            let _out_events = unsafe { ManuallyDrop::take(&mut buffers[0].pEvents) };

            match res {
                Ok(()) => {
                    let Some(sample) = out_sample else {
                        return Ok(None);
                    };
                    let contig: IMFMediaBuffer = unsafe { sample.ConvertToContiguousBuffer() }
                        .map_err(|e| format!("ConvertToContiguousBuffer failed: {}", e))?;

                    let mut data_ptr: *mut u8 = std::ptr::null_mut();
                    let mut cur_len: u32 = 0;
                    unsafe { contig.Lock(&mut data_ptr, None, Some(&mut cur_len)) }
                        .map_err(|e| format!("Output IMFMediaBuffer::Lock failed: {}", e))?;

                    if !data_ptr.is_null() && cur_len > 0 {
                        let slice =
                            unsafe { std::slice::from_raw_parts(data_ptr, cur_len as usize) };
                        out_nal.extend_from_slice(slice);
                    }
                    let _ = unsafe { contig.Unlock() };

                    if out_nal.is_empty() {
                        return Ok(None);
                    }

                    let clean_point = unsafe { sample.GetUINT32(&MFSampleExtension_CleanPoint) }
                        .unwrap_or(0)
                        != 0;
                    let is_key = clean_point || contains_idr_nal(out_nal);
                    return Ok(Some(is_key));
                }
                Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => {
                    return Ok(None);
                }
                Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE && attempt == 0 => {
                    // Driver negotiated an updated output media type; accept it and retry once.
                    if let Ok(new_type) = unsafe {
                        self.transform
                            .GetOutputAvailableType(self.out_stream_id, 0)
                    } {
                        let _ = unsafe {
                            self.transform
                                .SetOutputType(self.out_stream_id, &new_type, 0)
                        };
                        if let Ok(info) =
                            unsafe { self.transform.GetOutputStreamInfo(self.out_stream_id) }
                        {
                            self.provides_output_samples = (info.dwFlags
                                & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32
                                    | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0 as u32))
                                != 0;
                            self.output_buf_min_size = info.cbSize;
                        }
                    }
                }
                Err(e) => {
                    return Err(format!("MFT ProcessOutput failed: {}", e));
                }
            }
        }
        Ok(None)
    }
}

fn read_friendly_name(activate: &IMFActivate) -> String {
    unsafe {
        let mut ptr = PWSTR::null();
        let mut len = 0u32;
        if activate
            .GetAllocatedString(&MFT_FRIENDLY_NAME_Attribute, &mut ptr, &mut len)
            .is_ok()
            && !ptr.is_null()
        {
            let slice = std::slice::from_raw_parts(ptr.0, len as usize);
            let s = String::from_utf16_lossy(slice);
            CoTaskMemFree(Some(ptr.0 as *const _));
            if !s.trim().is_empty() {
                return s;
            }
        }
    }
    "Hardware H.264 MFT".to_string()
}

fn create_dxgi_device_manager() -> Result<(ID3D11Device, IMFDXGIDeviceManager), String> {
    let feature_levels = [
        D3D_FEATURE_LEVEL_11_1,
        D3D_FEATURE_LEVEL_11_0,
        D3D_FEATURE_LEVEL_10_1,
        D3D_FEATURE_LEVEL_10_0,
    ];
    let mut device: Option<ID3D11Device> = None;
    unsafe {
        D3D11CreateDevice(
            None,
            D3D_DRIVER_TYPE_HARDWARE,
            HMODULE::default(),
            D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            Some(&feature_levels),
            D3D11_SDK_VERSION,
            Some(&mut device),
            None,
            None,
        )
    }
    .map_err(|e| format!("D3D11CreateDevice failed: {}", e))?;

    let device = device.ok_or_else(|| "D3D11CreateDevice returned null device".to_string())?;

    if let Ok(mt) = device.cast::<ID3D11Multithread>() {
        unsafe {
            let _ = mt.SetMultithreadProtected(true);
        }
    }

    let mut reset_token: u32 = 0;
    let mut manager: Option<IMFDXGIDeviceManager> = None;
    unsafe { MFCreateDXGIDeviceManager(&mut reset_token, &mut manager) }
        .map_err(|e| format!("MFCreateDXGIDeviceManager failed: {}", e))?;
    let manager =
        manager.ok_or_else(|| "MFCreateDXGIDeviceManager returned null manager".to_string())?;

    unsafe { manager.ResetDevice(&device, reset_token) }
        .map_err(|e| format!("IMFDXGIDeviceManager::ResetDevice failed: {}", e))?;

    Ok((device, manager))
}

fn pack_u32_pair(high: u32, low: u32) -> u64 {
    ((high as u64) << 32) | (low as u64)
}

#[allow(clippy::too_many_arguments)]
fn try_init_mft(
    activate: IMFActivate,
    friendly: &str,
    width: u32,
    height: u32,
    quality: u8,
    fps: u8,
    com: ComGuard,
    mf: MfGuard,
) -> Result<MfH264Encoder, (String, ComGuard, MfGuard)> {
    let transform: IMFTransform = match unsafe { activate.ActivateObject() } {
        Ok(t) => t,
        Err(e) => return Err((format!("ActivateObject failed: {}", e), com, mf)),
    };

    // Check async MFT & D3D11 awareness attributes.
    let mut is_async = false;
    let mut d3d11_aware = false;
    if let Ok(attrs) = unsafe { transform.GetAttributes() } {
        if unsafe { attrs.GetUINT32(&MF_TRANSFORM_ASYNC) }.unwrap_or(0) != 0 {
            is_async = true;
            if let Err(e) = unsafe { attrs.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1) } {
                let _ = unsafe { activate.ShutdownObject() };
                return Err((format!("Failed to unlock async MFT: {}", e), com, mf));
            }
        }
        d3d11_aware = unsafe { attrs.GetUINT32(&MF_SA_D3D11_AWARE) }.unwrap_or(0) != 0;
    }

    let event_gen = if is_async {
        match transform.cast::<IMFMediaEventGenerator>() {
            Ok(ev) => Some(ev),
            Err(e) => {
                let _ = unsafe { activate.ShutdownObject() };
                return Err((
                    format!("Async MFT missing IMFMediaEventGenerator: {}", e),
                    com,
                    mf,
                ));
            }
        }
    } else {
        None
    };

    let (d3d_device, dxgi_manager) = if d3d11_aware {
        match create_dxgi_device_manager() {
            Ok((dev, mgr)) => {
                let raw_ptr = mgr.as_raw() as usize;
                if let Err(e) =
                    unsafe { transform.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, raw_ptr) }
                {
                    tracing::debug!(
                        encoder = %friendly,
                        error = %e,
                        "MFT_MESSAGE_SET_D3D_MANAGER rejected; continuing with system-memory path"
                    );
                    (None, None)
                } else {
                    (Some(dev), Some(mgr))
                }
            }
            Err(e) => {
                tracing::debug!(
                    encoder = %friendly,
                    error = %e,
                    "D3D11 device manager unavailable; continuing without D3D manager"
                );
                (None, None)
            }
        }
    } else {
        (None, None)
    };

    let (in_stream_id, out_stream_id) = {
        let mut in_ids = [0u32; 1];
        let mut out_ids = [0u32; 1];
        match unsafe { transform.GetStreamIDs(&mut in_ids, &mut out_ids) } {
            Ok(()) => (in_ids[0], out_ids[0]),
            Err(e) if e.code() == E_NOTIMPL => (0, 0),
            Err(_) => (0, 0),
        }
    };

    let q = quality.clamp(30, 95);
    let bps = ((q as u32) * 55_000).clamp(800_000, 6_000_000);
    let fps_u32 = fps.clamp(2, 60) as u32;

    // Configure low-latency real-time encoding via ICodecAPI before setting media types.
    let codec_api = transform.cast::<ICodecAPI>().ok();
    if let Some(ref api) = codec_api {
        unsafe {
            let _ = api.SetValue(&CODECAPI_AV_LOW_LATENCY_MODE, &VARIANT::from(true));
            let _ = api.SetValue(
                &CODECAPI_AV_ENC_COMMON_RATE_CONTROL_MODE,
                &VARIANT::from(eAVEncCommonRateControlMode_CBR.0 as u32),
            );
            let _ = api.SetValue(&CODECAPI_AV_ENC_COMMON_MEAN_BIT_RATE, &VARIANT::from(bps));
            let gop = fps_u32.saturating_mul(4).clamp(30, 240);
            let _ = api.SetValue(&CODECAPI_AV_ENC_MPV_GOP_SIZE, &VARIANT::from(gop));
            let _ = api.SetValue(
                &CODECAPI_AV_ENC_MPV_DEFAULT_B_PICTURE_COUNT,
                &VARIANT::from(0u32),
            );
            let _ = api.SetValue(&CODECAPI_AV_ENC_H264_CABAC_ENABLE, &VARIANT::from(false));
        }
    }

    // 1. Output type: H.264 Baseline (compatible with WebCodecs avc1.42E01F).
    let output_type = match unsafe { MFCreateMediaType() } {
        Ok(mt) => mt,
        Err(e) => {
            let _ = unsafe { activate.ShutdownObject() };
            return Err((format!("MFCreateMediaType(out) failed: {}", e), com, mf));
        }
    };
    unsafe {
        let _ = output_type.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        let _ = output_type.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264);
        let _ = output_type.SetUINT32(&MF_MT_AVG_BITRATE, bps);
        let _ = output_type.SetUINT64(&MF_MT_FRAME_SIZE, pack_u32_pair(width, height));
        let _ = output_type.SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(fps_u32, 1));
        let _ = output_type.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32);
        let _ = output_type.SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Base.0 as u32);
    }
    if let Err(e) = unsafe { transform.SetOutputType(out_stream_id, &output_type, 0) } {
        let _ = unsafe { activate.ShutdownObject() };
        return Err((format!("SetOutputType(H.264) failed: {}", e), com, mf));
    }

    // 2. Input type: NV12 (universally supported by Intel QSV, AMD VCN, NVIDIA NVENC).
    let input_type = match unsafe { MFCreateMediaType() } {
        Ok(mt) => mt,
        Err(e) => {
            let _ = unsafe { activate.ShutdownObject() };
            return Err((format!("MFCreateMediaType(in) failed: {}", e), com, mf));
        }
    };
    unsafe {
        let _ = input_type.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        let _ = input_type.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_NV12);
        let _ = input_type.SetUINT64(&MF_MT_FRAME_SIZE, pack_u32_pair(width, height));
        let _ = input_type.SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(fps_u32, 1));
        let _ = input_type.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32);
        let _ = input_type.SetUINT32(&MF_MT_DEFAULT_STRIDE, width);
    }
    if let Err(e) = unsafe { transform.SetInputType(in_stream_id, &input_type, 0) } {
        let _ = unsafe { activate.ShutdownObject() };
        return Err((format!("SetInputType(NV12) failed: {}", e), com, mf));
    }

    let (provides_output_samples, output_buf_min_size) =
        match unsafe { transform.GetOutputStreamInfo(out_stream_id) } {
            Ok(info) => (
                (info.dwFlags
                    & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32
                        | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0 as u32))
                    != 0,
                info.cbSize,
            ),
            Err(_) => (false, width * height),
        };

    if let Err(e) = unsafe { transform.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0) } {
        let _ = unsafe { activate.ShutdownObject() };
        return Err((format!("MFT_MESSAGE_NOTIFY_BEGIN_STREAMING failed: {}", e), com, mf));
    }
    if let Err(e) = unsafe { transform.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0) } {
        let _ = unsafe { activate.ShutdownObject() };
        return Err((format!("MFT_MESSAGE_NOTIFY_START_OF_STREAM failed: {}", e), com, mf));
    }

    let nv12_len = (width as usize) * (height as usize) * 3 / 2;

    Ok(MfH264Encoder {
        name: friendly.to_string(),
        width,
        height,
        fps: fps_u32,
        in_stream_id,
        out_stream_id,
        is_async,
        provides_output_samples,
        output_buf_min_size,
        pending_need_input: 0,
        nv12_buf: vec![0u8; nv12_len],
        codec_api,
        event_gen,
        transform,
        _dxgi_manager: dxgi_manager,
        _d3d_device: d3d_device,
        activate,
        _mf: mf,
        _com: com,
    })
}

fn create_nv12_sample(nv12: &[u8], pts_ms: u64, fps: u32) -> Result<IMFSample, String> {
    let sample = unsafe { MFCreateSample() }
        .map_err(|e| format!("MFCreateSample failed: {}", e))?;
    let buffer = unsafe { MFCreateMemoryBuffer(nv12.len() as u32) }
        .map_err(|e| format!("MFCreateMemoryBuffer failed: {}", e))?;

    let mut dst_ptr: *mut u8 = std::ptr::null_mut();
    unsafe { buffer.Lock(&mut dst_ptr, None, None) }
        .map_err(|e| format!("Input IMFMediaBuffer::Lock failed: {}", e))?;
    if dst_ptr.is_null() {
        let _ = unsafe { buffer.Unlock() };
        return Err("Input IMFMediaBuffer::Lock returned null".to_string());
    }
    unsafe {
        std::ptr::copy_nonoverlapping(nv12.as_ptr(), dst_ptr, nv12.len());
        let _ = buffer.Unlock();
        buffer
            .SetCurrentLength(nv12.len() as u32)
            .map_err(|e| format!("SetCurrentLength failed: {}", e))?;
        sample
            .AddBuffer(&buffer)
            .map_err(|e| format!("IMFSample::AddBuffer failed: {}", e))?;
        // Media Foundation timestamps are in 100-nanosecond units.
        let pts_hns = (pts_ms as i64).saturating_mul(10_000);
        let dur_hns = 10_000_000i64 / (fps.max(1) as i64);
        let _ = sample.SetSampleTime(pts_hns);
        let _ = sample.SetSampleDuration(dur_hns);
    }
    Ok(sample)
}

fn create_empty_sample(capacity: u32) -> Result<IMFSample, String> {
    let sample = unsafe { MFCreateSample() }
        .map_err(|e| format!("MFCreateSample(out) failed: {}", e))?;
    let buffer = unsafe { MFCreateMemoryBuffer(capacity) }
        .map_err(|e| format!("MFCreateMemoryBuffer(out) failed: {}", e))?;
    unsafe { sample.AddBuffer(&buffer) }
        .map_err(|e| format!("IMFSample::AddBuffer(out) failed: {}", e))?;
    Ok(sample)
}

/// Convert packed BGRA8 or RGBA8 pixels into NV12 (BT.601 studio-swing YUV 4:2:0).
///
/// `width` and `height` must be even.
pub fn rgba_or_bgra_to_nv12(
    src: &[u8],
    width: u32,
    height: u32,
    layout: InputPixelLayout,
    dst: &mut Vec<u8>,
) {
    let w = width as usize;
    let h = height as usize;
    let y_size = w * h;
    let total = y_size + (w * h / 2);
    if dst.len() != total {
        dst.resize(total, 0);
    }
    let (y_plane, uv_plane) = dst.split_at_mut(y_size);
    let stride = w * 4;

    let (r_off, g_off, b_off) = match layout {
        InputPixelLayout::Bgra => (2, 1, 0),
        InputPixelLayout::Rgba => (0, 1, 2),
    };

    // Process 2x2 pixel blocks so Y and subsampled UV are computed in a single pass.
    for row in (0..h).step_by(2) {
        let src_row0 = &src[row * stride..(row + 1) * stride];
        let src_row1 = &src[(row + 1) * stride..(row + 2) * stride];
        let (y_row0, y_row1) = y_plane[row * w..(row + 2) * w].split_at_mut(w);
        let uv_row = &mut uv_plane[(row / 2) * w..(row / 2 + 1) * w];

        for col in (0..w).step_by(2) {
            let p00 = col * 4;
            let p01 = p00 + 4;

            let r00 = src_row0[p00 + r_off] as i32;
            let g00 = src_row0[p00 + g_off] as i32;
            let b00 = src_row0[p00 + b_off] as i32;

            let r01 = src_row0[p01 + r_off] as i32;
            let g01 = src_row0[p01 + g_off] as i32;
            let b01 = src_row0[p01 + b_off] as i32;

            let r10 = src_row1[p00 + r_off] as i32;
            let g10 = src_row1[p00 + g_off] as i32;
            let b10 = src_row1[p00 + b_off] as i32;

            let r11 = src_row1[p01 + r_off] as i32;
            let g11 = src_row1[p01 + g_off] as i32;
            let b11 = src_row1[p01 + b_off] as i32;

            y_row0[col] = (((66 * r00 + 129 * g00 + 25 * b00 + 128) >> 8) + 16).clamp(16, 235) as u8;
            y_row0[col + 1] =
                (((66 * r01 + 129 * g01 + 25 * b01 + 128) >> 8) + 16).clamp(16, 235) as u8;
            y_row1[col] = (((66 * r10 + 129 * g10 + 25 * b10 + 128) >> 8) + 16).clamp(16, 235) as u8;
            y_row1[col + 1] =
                (((66 * r11 + 129 * g11 + 25 * b11 + 128) >> 8) + 16).clamp(16, 235) as u8;

            let r_avg = (r00 + r01 + r10 + r11 + 2) >> 2;
            let g_avg = (g00 + g01 + g10 + g11 + 2) >> 2;
            let b_avg = (b00 + b01 + b10 + b11 + 2) >> 2;

            let u = (((-38 * r_avg - 74 * g_avg + 112 * b_avg + 128) >> 8) + 128).clamp(16, 240)
                as u8;
            let v = (((112 * r_avg - 94 * g_avg - 18 * b_avg + 128) >> 8) + 128).clamp(16, 240)
                as u8;

            uv_row[col] = u;
            uv_row[col + 1] = v;
        }
    }
}

/// Inspect an Annex-B H.264 byte stream and return `true` if it contains an IDR slice (NAL type 5).
pub fn contains_idr_nal(annex_b: &[u8]) -> bool {
    let mut i = 0;
    let len = annex_b.len();
    while i + 3 < len {
        let start_len = if annex_b[i] == 0 && annex_b[i + 1] == 0 {
            if annex_b[i + 2] == 1 {
                3
            } else if i + 4 < len && annex_b[i + 2] == 0 && annex_b[i + 3] == 1 {
                4
            } else {
                0
            }
        } else {
            0
        };
        if start_len > 0 {
            let nal_idx = i + start_len;
            if nal_idx < len {
                let nal_type = annex_b[nal_idx] & 0x1F;
                if nal_type == 5 {
                    return true;
                }
            }
            i = nal_idx + 1;
        } else {
            i += 1;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bgra_and_rgba_to_nv12_pure_white_and_black() {
        let w = 4u32;
        let h = 4u32;
        let white_bgra = vec![255u8; (w * h * 4) as usize];
        let mut nv12 = Vec::new();
        rgba_or_bgra_to_nv12(&white_bgra, w, h, InputPixelLayout::Bgra, &mut nv12);
        assert_eq!(nv12.len(), (w * h * 3 / 2) as usize);
        assert!(nv12[..(w * h) as usize].iter().all(|&y| y == 235));
        assert!(nv12[(w * h) as usize..].iter().all(|&uv| uv == 128));

        let black_rgba = vec![0u8; (w * h * 4) as usize];
        rgba_or_bgra_to_nv12(&black_rgba, w, h, InputPixelLayout::Rgba, &mut nv12);
        assert!(nv12[..(w * h) as usize].iter().all(|&y| y == 16));
        assert!(nv12[(w * h) as usize..].iter().all(|&uv| uv == 128));
    }

    #[test]
    fn annex_b_idr_detection() {
        // SPS (7) + PPS (8) + IDR (5)
        let keyframe = [0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x68, 0xCE, 0, 0, 1, 0x65, 0x88];
        assert!(contains_idr_nal(&keyframe));
        // Non-IDR slice (1)
        let delta = [0, 0, 0, 1, 0x41, 0x9A, 0x01];
        assert!(!contains_idr_nal(&delta));
    }

    #[test]
    fn hw_h264_smoke_test_if_present() {
        match MfH264Encoder::new(640, 360, 70, 30) {
            Ok(mut enc) => {
                let mut pixels = vec![0u8; 640 * 360 * 4];
                for (i, chunk) in pixels.chunks_exact_mut(4).enumerate() {
                    chunk[0] = (i % 251) as u8;
                    chunk[1] = ((i / 7) % 251) as u8;
                    chunk[2] = ((i / 13) % 251) as u8;
                    chunk[3] = 255;
                }
                let mut nal = Vec::new();
                let mut produced = false;
                for frame_idx in 0..5u64 {
                    let res = enc
                        .encode(
                            &pixels,
                            InputPixelLayout::Bgra,
                            frame_idx * 33,
                            frame_idx == 0,
                            &mut nal,
                        )
                        .expect("hardware H.264 encode should succeed");
                    if let Some(_is_key) = res {
                        assert!(!nal.is_empty());
                        produced = true;
                        break;
                    }
                }
                assert!(
                    produced,
                    "hardware H.264 encoder '{}' should emit at least one frame within 5 inputs",
                    enc.name()
                );
            }
            Err(_) => {
                // Host/VM has no hardware H.264 MFT; software OpenH264 fallback handles this case.
            }
        }
    }
}

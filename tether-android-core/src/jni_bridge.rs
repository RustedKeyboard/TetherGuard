#![cfg(target_os = "android")]

use crate::{AndroidAgentHandle, AndroidHostCallbacks};
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jstring, JNI_FALSE, JNI_TRUE};
use jni::{JNIEnv, JavaVM};
use tether_core::SystemTelemetry;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

static ACTIVE_AGENT: OnceLock<Mutex<Option<AndroidAgentHandle>>> = OnceLock::new();

fn agent_slot() -> &'static Mutex<Option<AndroidAgentHandle>> {
    ACTIVE_AGENT.get_or_init(|| Mutex::new(None))
}

struct JniCallbacks {
    vm: JavaVM,
    callback_obj: GlobalRef,
}

impl JniCallbacks {
    fn with_env<F, R>(&self, f: F) -> Option<R>
    where
        F: FnOnce(&mut JNIEnv) -> jni::errors::Result<R>,
    {
        let mut guard = self.vm.attach_current_thread().ok()?;
        f(&mut guard).ok()
    }
}

impl AndroidHostCallbacks for JniCallbacks {
    fn on_state_changed(&self, state: &str, detail: &str) {
        let _ = self.with_env(|env| {
            let j_state = env.new_string(state)?;
            let j_detail = env.new_string(detail)?;
            env.call_method(
                self.callback_obj.as_obj(),
                "onNativeStateChanged",
                "(Ljava/lang/String;Ljava/lang/String;)V",
                &[JValue::Object(&j_state), JValue::Object(&j_detail)],
            )?;
            Ok(())
        });
    }

    fn on_desktop_control(&self, active: bool, quality: u8, fps: u8) {
        let _ = self.with_env(|env| {
            env.call_method(
                self.callback_obj.as_obj(),
                "onNativeDesktopControl",
                "(ZII)V",
                &[
                    JValue::Bool(if active { JNI_TRUE } else { JNI_FALSE }),
                    JValue::Int(quality as jint),
                    JValue::Int(fps as jint),
                ],
            )?;
            Ok(())
        });
    }

    fn on_pointer_event(&self, action: &str, nx: f64, ny: f64, button: u8, delta_y: i32) {
        let _ = self.with_env(|env| {
            let j_act = env.new_string(action)?;
            env.call_method(
                self.callback_obj.as_obj(),
                "onNativePointerEvent",
                "(Ljava/lang/String;FFII)V",
                &[
                    JValue::Object(&j_act),
                    JValue::Float(nx as f32),
                    JValue::Float(ny as f32),
                    JValue::Int(button as jint),
                    JValue::Int(delta_y as jint),
                ],
            )?;
            Ok(())
        });
    }

    fn on_key_event(&self, action: &str, code: &str, key: &str) {
        let _ = self.with_env(|env| {
            let j_act = env.new_string(action)?;
            let j_code = env.new_string(code)?;
            let j_key = env.new_string(key)?;
            env.call_method(
                self.callback_obj.as_obj(),
                "onNativeKeyEvent",
                "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
                &[
                    JValue::Object(&j_act),
                    JValue::Object(&j_code),
                    JValue::Object(&j_key),
                ],
            )?;
            Ok(())
        });
    }

    fn on_clipboard_set(&self, text: &str) {
        let _ = self.with_env(|env| {
            let j_txt = env.new_string(text)?;
            env.call_method(
                self.callback_obj.as_obj(),
                "onNativeClipboardSet",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&j_txt)],
            )?;
            Ok(())
        });
    }

    fn on_clipboard_get(&self) -> Option<String> {
        self.with_env(|env| {
            let res = env
                .call_method(
                    self.callback_obj.as_obj(),
                    "onNativeClipboardGet",
                    "()Ljava/lang/String;",
                    &[],
                )?
                .l()?;
            if res.is_null() {
                return Ok(None);
            }
            let jstr = JString::from(res);
            let text: String = env.get_string(&jstr)?.into();
            Ok(Some(text))
        })
        .flatten()
    }

    fn on_telemetry_snapshot(&self) -> Option<SystemTelemetry> {
        let json_str = self
            .with_env(|env| {
                let res = env
                    .call_method(
                        self.callback_obj.as_obj(),
                        "onNativeTelemetryJson",
                        "()Ljava/lang/String;",
                        &[],
                    )?
                    .l()?;
                if res.is_null() {
                    return Ok(None);
                }
                let jstr = JString::from(res);
                let text: String = env.get_string(&jstr)?.into();
                Ok(Some(text))
            })
            .flatten()?;
        serde_json::from_str::<SystemTelemetry>(&json_str).ok()
    }

    fn on_device_model(&self) -> String {
        self.with_env(|env| {
            let res = env
                .call_method(
                    self.callback_obj.as_obj(),
                    "onNativeDeviceModel",
                    "()Ljava/lang/String;",
                    &[],
                )?
                .l()?;
            if res.is_null() {
                return Ok("Android-Device".to_string());
            }
            let jstr = JString::from(res);
            let text: String = env.get_string(&jstr)?.into();
            Ok(text)
        })
        .unwrap_or_else(|| "Android-Device".to_string())
    }
}

#[no_mangle]
pub extern "system" fn Java_com_tether_agent_NativeBridge_nativeVerifyProfile(
    mut env: JNIEnv,
    _class: JClass,
    profile_input: JString,
) -> jstring {
    let raw: String = match env.get_string(&profile_input) {
        Ok(s) => s.into(),
        Err(e) => {
            let err = serde_json::json!({ "ok": false, "error": format!("JNI string error: {}", e) }).to_string();
            return env.new_string(err).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut());
        }
    };
    let out = match tether_core::verify_profile_input(&raw) {
        Ok(cfg) => serde_json::json!({
            "ok": true,
            "device_name": cfg.device_name,
            "group_name": cfg.group_name,
            "group_id": cfg.group_id,
            "client_key_id": cfg.client_key_id,
            "server_addr": cfg.server_addr,
            "fallback_server_addr": cfg.fallback_server_addr,
            "auto_persist": cfg.auto_persist,
        })
        .to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    };
    env.new_string(out)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_tether_agent_NativeBridge_nativeStartAgent(
    mut env: JNIEnv,
    _class: JClass,
    profile_input: JString,
    storage_root: JString,
    callback_obj: JObject,
) -> jstring {
    let raw: String = match env.get_string(&profile_input) {
        Ok(s) => s.into(),
        Err(e) => {
            return env
                .new_string(format!("Invalid profile string: {}", e))
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };
    let root_str: String = env
        .get_string(&storage_root)
        .map(|s| s.into())
        .unwrap_or_else(|_| "/storage/emulated/0".to_string());

    let vm = match env.get_java_vm() {
        Ok(v) => v,
        Err(e) => {
            return env
                .new_string(format!("Failed to obtain JavaVM: {}", e))
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };
    let global_cb = match env.new_global_ref(callback_obj) {
        Ok(g) => g,
        Err(e) => {
            return env
                .new_string(format!("Failed to retain callback ref: {}", e))
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };

    let callbacks: Arc<dyn AndroidHostCallbacks> = Arc::new(JniCallbacks {
        vm,
        callback_obj: global_cb,
    });

    if let Ok(mut slot) = agent_slot().lock() {
        if let Some(prev) = slot.take() {
            prev.stop();
        }
        match AndroidAgentHandle::start(&raw, PathBuf::from(root_str), callbacks) {
            Ok(handle) => {
                *slot = Some(handle);
                env.new_string("")
                    .map(|s| s.into_raw())
                    .unwrap_or(std::ptr::null_mut())
            }
            Err(e) => env
                .new_string(e)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut()),
        }
    } else {
        env.new_string("Agent lock poisoned")
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    }
}

#[no_mangle]
pub extern "system" fn Java_com_tether_agent_NativeBridge_nativePushScreenFrame(
    env: JNIEnv,
    _class: JClass,
    width: jint,
    height: jint,
    jpeg_bytes: JByteArray,
) {
    if width <= 0 || height <= 0 {
        return;
    }
    let bytes = match env.convert_byte_array(&jpeg_bytes) {
        Ok(b) if !b.is_empty() => b,
        _ => return,
    };
    if let Ok(slot) = agent_slot().lock() {
        if let Some(ref handle) = *slot {
            handle.push_screen_jpeg(width as u32, height as u32, bytes);
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_tether_agent_NativeBridge_nativeStopAgent(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Ok(mut slot) = agent_slot().lock() {
        if let Some(prev) = slot.take() {
            prev.stop();
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_tether_agent_NativeBridge_nativeIsRunning(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    let running = agent_slot()
        .lock()
        .map(|s| s.as_ref().map(|h| h.is_running()).unwrap_or(false))
        .unwrap_or(false);
    if running {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

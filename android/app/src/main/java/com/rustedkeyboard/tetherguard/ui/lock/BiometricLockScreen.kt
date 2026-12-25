package com.rustedkeyboard.tetherguard.ui.lock

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.rustedkeyboard.tetherguard.R
import com.rustedkeyboard.tetherguard.security.AppLockState
import com.rustedkeyboard.tetherguard.security.LockReason

@Composable
fun BiometricLockScreen(
    lockState: AppLockState,
    onRequestAuthenticate: () -> Unit,
    onRecheckDeviceSecurity: () -> Unit,
) {
    val context = LocalContext.current

    // Auto-launch the system BiometricPrompt once whenever entering a fresh Locked state.
    LaunchedEffect(lockState) {
        if (lockState is AppLockState.Locked && lockState.errorMessage == null) {
            onRequestAuthenticate()
        }
    }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background,
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(32.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            when (lockState) {
                is AppLockState.Locked -> {
                    Image(
                        painter = painterResource(R.drawable.ic_tetherguard_badge),
                        contentDescription = "TetherGuard",
                        modifier = Modifier.size(72.dp),
                    )
                    Spacer(modifier = Modifier.height(20.dp))
                    Text(
                        text = "TetherGuard Locked",
                        style = MaterialTheme.typography.headlineSmall,
                        textAlign = TextAlign.Center,
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    val reasonText = when (lockState.reason) {
                        LockReason.APP_LAUNCH -> "Authenticate to open parent controls."
                        LockReason.GRACE_PERIOD_EXPIRED -> "Session timed out. Authenticate to continue."
                        LockReason.MANUAL_LOCK -> "App was locked manually. Authenticate to resume."
                    }
                    Text(
                        text = reasonText,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                    )
                    if (!lockState.errorMessage.isNullOrBlank()) {
                        Spacer(modifier = Modifier.height(16.dp))
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(
                                containerColor = MaterialTheme.colorScheme.errorContainer,
                            ),
                        ) {
                            Text(
                                text = lockState.errorMessage,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.padding(14.dp),
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(24.dp))
                    Button(
                        onClick = onRequestAuthenticate,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Fingerprint,
                            contentDescription = null,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(modifier = Modifier.size(8.dp))
                        Text("Unlock with Biometrics / PIN")
                    }
                }
                AppLockState.DeviceSecurityNotConfigured -> {
                    Icon(
                        imageVector = Icons.Default.Security,
                        contentDescription = null,
                        modifier = Modifier.size(64.dp),
                        tint = MaterialTheme.colorScheme.error,
                    )
                    Spacer(modifier = Modifier.height(20.dp))
                    Text(
                        text = "Device Lock Required",
                        style = MaterialTheme.typography.headlineSmall,
                        textAlign = TextAlign.Center,
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "TetherGuard requires a screen lock (PIN, pattern, password, or biometric) so kids cannot open parental controls on an unlocked phone.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                    )
                    Spacer(modifier = Modifier.height(24.dp))
                    Button(
                        onClick = {
                            context.startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS))
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Open Android Security Settings")
                    }
                    Spacer(modifier = Modifier.height(12.dp))
                    OutlinedButton(
                        onClick = onRecheckDeviceSecurity,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("I've Enabled a Screen Lock")
                    }
                }
                AppLockState.Unlocked -> Unit
            }
        }
    }
}

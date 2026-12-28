package com.example.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

@Immutable
data class SecuritySemanticColors(
    val safe: Color,
    val safeContainer: Color,
    val onSafeContainer: Color,
    val suspicious: Color,
    val suspiciousContainer: Color,
    val onSuspiciousContainer: Color,
    val malicious: Color,
    val maliciousContainer: Color,
    val onMaliciousContainer: Color,
    val unknown: Color,
    val unknownContainer: Color,
    val onUnknownContainer: Color,
)

private val DarkSecurityColors = SecuritySemanticColors(
    safe = CyberEmerald,
    safeContainer = CyberEmeraldContainer,
    onSafeContainer = OnCyberEmeraldContainer,
    suspicious = WarningAmber,
    suspiciousContainer = WarningAmberContainer,
    onSuspiciousContainer = OnWarningAmberContainer,
    malicious = ThreatCrimson,
    maliciousContainer = ThreatCrimsonContainer,
    onMaliciousContainer = OnThreatCrimsonContainer,
    unknown = SteelBlue,
    unknownContainer = SteelBlueContainer,
    onUnknownContainer = OnSteelBlueContainer,
)

private val LightSecurityColors = SecuritySemanticColors(
    safe = EmeraldLight,
    safeContainer = EmeraldLightContainer,
    onSafeContainer = OnEmeraldLightContainer,
    suspicious = AmberLight,
    suspiciousContainer = AmberLightContainer,
    onSuspiciousContainer = OnAmberLightContainer,
    malicious = CrimsonLight,
    maliciousContainer = CrimsonLightContainer,
    onMaliciousContainer = OnCrimsonLightContainer,
    unknown = SteelLight,
    unknownContainer = SteelLightContainer,
    onUnknownContainer = OnSteelLightContainer,
)

val LocalSecurityColors = staticCompositionLocalOf { DarkSecurityColors }

private val DarkColorScheme = darkColorScheme(
    primary = CyberEmerald,
    onPrimary = Color(0xFF00241A),
    primaryContainer = CyberEmeraldContainer,
    onPrimaryContainer = OnCyberEmeraldContainer,
    secondary = SteelBlue,
    onSecondary = Color(0xFF001F3F),
    secondaryContainer = SteelBlueContainer,
    onSecondaryContainer = OnSteelBlueContainer,
    tertiary = WarningAmber,
    onTertiary = Color(0xFF2B1800),
    tertiaryContainer = WarningAmberContainer,
    onTertiaryContainer = OnWarningAmberContainer,
    background = ObsidianBg,
    onBackground = SlateTextPrimary,
    surface = ObsidianSurface,
    onSurface = SlateTextPrimary,
    surfaceVariant = ObsidianSurfaceHigh,
    onSurfaceVariant = SlateTextSecondary,
    surfaceContainerLowest = ObsidianBg,
    surfaceContainerLow = ObsidianSurface,
    surfaceContainer = ObsidianSurfaceHigh,
    surfaceContainerHigh = ObsidianSurfaceHighest,
    surfaceContainerHighest = Color(0xFF223652),
    outline = ObsidianOutline,
    outlineVariant = ObsidianOutlineVariant,
    error = ThreatCrimson,
    onError = Color(0xFF3A0005),
    errorContainer = ThreatCrimsonContainer,
    onErrorContainer = OnThreatCrimsonContainer,
)

private val LightColorScheme = lightColorScheme(
    primary = EmeraldLight,
    onPrimary = Color.White,
    primaryContainer = EmeraldLightContainer,
    onPrimaryContainer = OnEmeraldLightContainer,
    secondary = SteelLight,
    onSecondary = Color.White,
    secondaryContainer = SteelLightContainer,
    onSecondaryContainer = OnSteelLightContainer,
    tertiary = AmberLight,
    onTertiary = Color.White,
    tertiaryContainer = AmberLightContainer,
    onTertiaryContainer = OnAmberLightContainer,
    background = MistBg,
    onBackground = InkPrimary,
    surface = MistSurface,
    onSurface = InkPrimary,
    surfaceVariant = MistSurfaceHigh,
    onSurfaceVariant = InkSecondary,
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = MistBg,
    surfaceContainer = MistSurface,
    surfaceContainerHigh = MistSurfaceHigh,
    surfaceContainerHighest = MistSurfaceHighest,
    outline = MistOutline,
    outlineVariant = MistOutlineVariant,
    error = CrimsonLight,
    onError = Color.White,
    errorContainer = CrimsonLightContainer,
    onErrorContainer = OnCrimsonLightContainer,
)

private val SafeGuardShapes = Shapes(
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(22.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

@Composable
fun SafeGuardBDTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    val colorScheme = if (darkTheme) DarkColorScheme else LightColorScheme
    val securityColors = if (darkTheme) DarkSecurityColors else LightSecurityColors

    CompositionLocalProvider(LocalSecurityColors provides securityColors) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = SafeGuardTypography,
            shapes = SafeGuardShapes,
            content = content,
        )
    }
}

object SafeGuardTheme {
    val securityColors: SecuritySemanticColors
        @Composable get() = LocalSecurityColors.current
}

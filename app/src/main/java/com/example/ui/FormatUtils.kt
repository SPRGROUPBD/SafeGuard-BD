package com.example.ui

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

fun formatDuration(durationMs: Long): String {
    if (durationMs <= 0L) return "00:00:00"
    val totalSeconds = durationMs / 1000L
    val hours = totalSeconds / 3600L
    val minutes = (totalSeconds % 3600L) / 60L
    val seconds = totalSeconds % 60L
    return String.format(Locale.US, "%02d:%02d:%02d", hours, minutes, seconds)
}

fun formatTimestamp(epochMs: Long): String {
    if (epochMs <= 0L) return "Never"
    val formatter = SimpleDateFormat("MMM dd, HH:mm", Locale.getDefault())
    return formatter.format(Date(epochMs))
}

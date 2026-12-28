package com.example.security

import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import java.util.concurrent.atomic.AtomicLong

/**
 * In-process reactive stream connecting real [SmsPhishingReceiver] detections
 * and clearly labeled automated simulation events to the monitoring UI and
 * global instant warning banner.
 *
 * Privacy invariant: events live strictly in memory during the app session;
 * benign SMS messages are never written to Room or uploaded.
 */
data class SmsMonitorEvent(
    val id: Long,
    val sender: String,
    val bodyPreview: String,
    val result: SmsPhishingAnalyzer.SmsScanResult,
    val isSimulated: Boolean,
    val label: String? = null,
    val timestampMs: Long = System.currentTimeMillis(),
)

object LiveSmsMonitorBus {
    private val nextId = AtomicLong(1L)

    private val _events = MutableSharedFlow<SmsMonitorEvent>(
        replay = 0,
        extraBufferCapacity = 32,
    )
    val events: SharedFlow<SmsMonitorEvent> = _events.asSharedFlow()

    fun emit(
        sender: String,
        body: String,
        result: SmsPhishingAnalyzer.SmsScanResult,
        isSimulated: Boolean,
        label: String? = null,
        timestampMs: Long = System.currentTimeMillis(),
    ): SmsMonitorEvent {
        val preview = body.trim().replace('\n', ' ').let {
            if (it.length > 160) it.take(157) + "..." else it
        }
        val event = SmsMonitorEvent(
            id = nextId.getAndIncrement(),
            sender = sender.ifBlank { "Unknown Sender" },
            bodyPreview = preview,
            result = result,
            isSimulated = isSimulated,
            label = label,
            timestampMs = timestampMs,
        )
        _events.tryEmit(event)
        return event
    }
}

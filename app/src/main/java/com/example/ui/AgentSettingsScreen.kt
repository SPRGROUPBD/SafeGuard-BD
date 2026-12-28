package com.example.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.example.data.local.SecurityPreferencesEntity

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AgentSettingsScreen(
    preferences: SecurityPreferencesEntity,
    sessionApiKey: String,
    onLanguageChange: (String) -> Unit,
    onThemeModeChange: (String) -> Unit,
    onSaveLlmConfig: (endpoint: String, model: String) -> Unit,
    onSessionApiKeyChange: (String) -> Unit,
    onOpenRules: () -> Unit,
    onOpenPrivacy: () -> Unit,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
) {
    BackHandler(onBack = onBack)
    val isBn = preferences.appLanguage == "BN"
    var endpoint by remember(preferences.llmEndpointUrl) { mutableStateOf(preferences.llmEndpointUrl) }
    var model by remember(preferences.llmModelName) { mutableStateOf(preferences.llmModelName) }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = onBack, modifier = Modifier.testTag("settings_back_button")) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                            contentDescription = if (isBn) "পিছনে যান" else "Back",
                        )
                    }
                },
                title = {
                    Column {
                        Text(if (isBn) "সেটিংস ও AI এজেন্ট" else "Settings & AI Agent")
                        Text(
                            text = "SafeGuard BD · SPR IT ZONE",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
            )
        },
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            // Language & Theme
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(18.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(
                            text = if (isBn) "ভাষা ও থিম" else "Language & Theme",
                            style = MaterialTheme.typography.titleMedium,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilterChip(
                                selected = !isBn,
                                onClick = { onLanguageChange("EN") },
                                label = { Text("English") },
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("lang_en_chip"),
                            )
                            FilterChip(
                                selected = isBn,
                                onClick = { onLanguageChange("BN") },
                                label = { Text("বাংলা") },
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("lang_bn_chip"),
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            listOf("DARK" to "Dark", "LIGHT" to "Light", "SYSTEM" to "System").forEach { (mode, label) ->
                                FilterChip(
                                    selected = preferences.themeMode == mode,
                                    onClick = { onThemeModeChange(mode) },
                                    label = { Text(label) },
                                    modifier = Modifier
                                        .heightIn(min = 48.dp)
                                        .testTag("theme_${mode.lowercase()}_chip"),
                                )
                            }
                        }
                    }
                }
            }

            // Pluggable LLM Provider Config
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(18.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(
                            text = if (isBn) "Pluggable LLM প্রোভাইডার (ঐচ্ছিক)" else "Pluggable LLM Provider (Optional)",
                            style = MaterialTheme.typography.titleMedium,
                        )
                        Text(
                            text = if (isBn) {
                                "নিজস্ব OpenAI-compatible HTTPS endpoint দিন। API key কখনো ডিস্কে সেভ হয় না (শুধু এই সেশনের মেমরিতে থাকে)।"
                            } else {
                                "Connect any HTTPS OpenAI-compatible endpoint for AI-enriched explanations. API key stays strictly in memory for this session."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        OutlinedTextField(
                            value = endpoint,
                            onValueChange = { endpoint = it },
                            label = { Text("HTTPS Endpoint URL") },
                            placeholder = { Text("https://api.openai.com/v1/chat/completions") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = model,
                            onValueChange = { model = it },
                            label = { Text("Model Name") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = sessionApiKey,
                            onValueChange = onSessionApiKeyChange,
                            label = { Text("Session API Key (memory only)") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Button(
                            onClick = { onSaveLlmConfig(endpoint, model) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .testTag("save_llm_config_button"),
                        ) {
                            Text(if (isBn) "কনফিগ সংরক্ষণ করুন" else "Save LLM Endpoint")
                        }
                    }
                }
            }

            // Quick navigation to Domain/Sender Rules & Privacy/OEM docs
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(18.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(
                            text = if (isBn) "সুরক্ষা নিয়ম ও গোপনীয়তা" else "Rules, Privacy & Platform Scope",
                            style = MaterialTheme.typography.titleMedium,
                        )
                        OutlinedButton(
                            onClick = onOpenRules,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp),
                        ) {
                            Text(if (isBn) "ডোমেইন, সেন্ডার রুলস ও থ্রেট ডেটাবেস" else "Domain, Sender Rules & Threat DB")
                        }
                        OutlinedButton(
                            onClick = onOpenPrivacy,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp),
                        ) {
                            Text(if (isBn) "গোপনীয়তা, OEM গাইড ও প্লে-স্টোর কমপ্লায়েন্স" else "Privacy, OEM Guide & Play Compliance")
                        }
                        InfoNoticeBanner(
                            message = if (isBn) {
                                "এই অ্যান্ড্রয়েড অ্যাপটি অন-ডিভাইস আসল স্ক্যানিং ইঞ্জিন চালায় (APK, সোর্স কোড, ওয়েবসাইট/API প্যাসিভ চেক, Firebase রুলস, SMS মনিটর ও Spyware চেক)। React + FastAPI + PostgreSQL ওয়েব প্ল্যাটফর্ম আলাদা ক্লাউড সার্ভারে হোস্ট করতে হয়।"
                            } else {
                                "This Android app runs real on-device engines (APK, Source Code, Website/API passive check, Firebase rules, SMS monitor, and Spyware check). The multi-tier React + FastAPI + PostgreSQL web portal requires separate cloud hosting."
                            },
                            isWarning = false,
                        )
                    }
                }
            }
        }
    }
}

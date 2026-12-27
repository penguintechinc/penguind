//! Serde request and response models for [`crate::GazerClient`].
//!
//! Types that can hold secrets (`KeyRevealResponse`, `AddDestinationRequest`,
//! `UpdateDestinationRequest`) implement custom [`std::fmt::Debug`] so
//! stream keys and destination URLs are never printed to logs or panic traces.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Returns a fixed placeholder for a sensitive string field.
/// Used in `Debug` impls so secrets never reach logs.
fn redact_field(value: &str) -> &'static str {
    if value.is_empty() {
        "<empty>"
    } else {
        "<redacted>"
    }
}

/// Returns a fixed placeholder for a sensitive optional field.
/// Used in `Debug` impls so secrets never reach logs.
fn redact_opt(value: &Option<String>) -> &'static str {
    match value {
        Some(s) if !s.is_empty() => "<redacted>",
        Some(_) => "<empty>",
        None => "<none>",
    }
}

/// Generic acknowledgement response (`{"success": true, "message": "..."}`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct MessageResponse {
    #[serde(default = "default_true")]
    pub success: bool,
    #[serde(default)]
    pub message: String,
}

/// Serde default returning `true`.
/// Used for fields that are enabled unless explicitly disabled.
fn default_true() -> bool {
    true
}

/// Community stream configuration (never includes the plaintext stream key).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct StreamConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub ingest_url: Option<String>,
    #[serde(default)]
    pub stream_key_set: bool,
    #[serde(default)]
    pub stream_key_fingerprint: Option<String>,
    #[serde(default)]
    pub stream_key_rotated_at: Option<String>,
    #[serde(default)]
    pub video_codec: String,
    #[serde(default)]
    pub audio_codec: String,
    #[serde(default)]
    pub record_enabled: bool,
    #[serde(default)]
    pub transcode_enabled: bool,
    #[serde(default)]
    pub transcode_bitrate_kbps: Option<i64>,
    #[serde(default)]
    pub srt_ingest_url: Option<String>,
    #[serde(default)]
    pub whip_ingest_url: Option<String>,
    #[serde(default)]
    pub hls_playback_url: Option<String>,
    #[serde(default)]
    pub whep_playback_url: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

/// Wrapper returned by `GET /api/v1/admin/{community_id}/streams` and `PATCH`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ConfigResponse {
    #[serde(default = "default_true")]
    pub success: bool,
    pub config: Option<StreamConfig>,
}

/// Wrapper returned by `POST .../streams` and `POST .../streams/key/regenerate`.
/// The one-time plaintext key is in `stream_key` (`streamKey` on the wire).
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct KeyRevealResponse {
    #[serde(default = "default_true")]
    pub success: bool,
    pub config: StreamConfig,
    #[serde(rename = "streamKey", alias = "stream_key")]
    pub stream_key: String,
}

impl fmt::Debug for KeyRevealResponse {
    /// Formats this value with secrets redacted.
    /// Safe to log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRevealResponse")
            .field("success", &self.success)
            .field("config", &self.config)
            .field("stream_key", &redact_field(&self.stream_key))
            .finish()
    }
}

/// Request body for `POST /api/v1/admin/{community_id}/streams`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateStreamConfigRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_codec: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audio_codec: Option<String>,
}

/// Request body for `PATCH /api/v1/admin/{community_id}/streams`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStreamConfigRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_codec: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audio_codec: Option<String>,
}

/// Redacted output destination DTO returned by `hub-api`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct StreamDestination {
    pub id: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub rtmp_url: String,
    #[serde(default)]
    pub max_resolution: String,
    #[serde(default)]
    pub video_codec: String,
    #[serde(default)]
    pub audio_codec: Option<String>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub force_cut: bool,
    #[serde(default)]
    pub created_at: Option<String>,
}

/// Wrapper returned by `GET /api/v1/admin/{community_id}/streams/destinations`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DestinationsResponse {
    #[serde(default = "default_true")]
    pub success: bool,
    #[serde(default)]
    pub destinations: Vec<StreamDestination>,
}

/// Wrapper returned by destination create/update/force-cut endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DestinationResponse {
    #[serde(default = "default_true")]
    pub success: bool,
    pub destination: StreamDestination,
}

/// Request body for `POST /api/v1/admin/{community_id}/streams/destinations`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddDestinationRequest {
    pub platform: String,
    pub rtmp_url: String,
    pub stream_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_resolution: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_codec: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audio_codec: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

impl fmt::Debug for AddDestinationRequest {
    /// Formats this value with secrets redacted.
    /// Safe to log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddDestinationRequest")
            .field("platform", &self.platform)
            .field("rtmp_url", &redact_field(&self.rtmp_url))
            .field("stream_key", &redact_field(&self.stream_key))
            .field("protocol", &self.protocol)
            .field("max_resolution", &self.max_resolution)
            .field("video_codec", &self.video_codec)
            .field("audio_codec", &self.audio_codec)
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// Request body for `PATCH /api/v1/admin/{community_id}/streams/destinations/{id}`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateDestinationRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtmp_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_resolution: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_codec: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audio_codec: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

impl fmt::Debug for UpdateDestinationRequest {
    /// Formats this value with secrets redacted.
    /// Safe to log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateDestinationRequest")
            .field("platform", &self.platform)
            .field("rtmp_url", &redact_opt(&self.rtmp_url))
            .field("stream_key", &redact_opt(&self.stream_key))
            .field("protocol", &self.protocol)
            .field("max_resolution", &self.max_resolution)
            .field("video_codec", &self.video_codec)
            .field("audio_codec", &self.audio_codec)
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// Request body for `PUT .../destinations/{id}/force-cut`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToggleForceCutRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub force_cut: Option<bool>,
}

/// Live streaming status for a community.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct StreamStatus {
    #[serde(default)]
    pub is_streaming: bool,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub transcode_applied: bool,
    #[serde(default)]
    pub destinations_enabled: i64,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub pipeline_state: Option<String>,
    #[serde(default)]
    pub bitrate_kbps: Option<i64>,
    #[serde(default)]
    pub viewer_count: Option<i64>,
    #[serde(default)]
    pub hls_url: Option<String>,
}

/// Wrapper returned by `GET .../streams/status` and `POST .../start` / `.../stop`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct StatusResponse {
    #[serde(default = "default_true")]
    pub success: bool,
    #[serde(default)]
    pub status: StreamStatus,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
}

/// Optional request body for `POST /api/v1/admin/{community_id}/streams/start`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartStreamRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_resolution: Option<String>,
}

/// One live or featured stream summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct LiveStream {
    #[serde(default)]
    pub entity_id: Option<String>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub streamer_name: Option<String>,
    #[serde(default)]
    pub viewer_count: i64,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub is_live: bool,
}

/// Wrapper returned by `GET /api/v1/communities/{community_id}/streams` and `/featured`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct LiveStreamsResponse {
    #[serde(default = "default_true")]
    pub success: bool,
    #[serde(default)]
    pub streams: Vec<LiveStream>,
}

/// Live RTC room descriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct RoomInfo {
    #[serde(default)]
    pub room_id: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub locked: bool,
    #[serde(default)]
    pub max_participants: Option<i64>,
    #[serde(default)]
    pub participant_count: Option<i64>,
    #[serde(default)]
    pub created_at: Option<i64>,
}

/// Wrapper returned by `GET /api/v1/admin/{community_id}/calls/rooms`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct RoomsListResponse {
    #[serde(default = "default_true")]
    pub success: bool,
    #[serde(default)]
    pub rooms: Vec<RoomInfo>,
}

/// Request body for `POST /api/v1/admin/{community_id}/calls/rooms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRoomRequest {
    pub room_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_participants: Option<i64>,
}

/// Request body for `PATCH /api/v1/admin/{community_id}/calls/rooms/{room_name}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRoomRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_participants: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked: Option<bool>,
}

/// One participant in a call room.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct Participant {
    pub participant_id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub publisher: bool,
    #[serde(default)]
    pub subscriber: bool,
    #[serde(default)]
    pub muted: bool,
    #[serde(default)]
    pub joined_at: Option<i64>,
}

/// Wrapper returned by `GET .../calls/rooms/{room_name}/participants`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct ParticipantsResponse {
    #[serde(default = "default_true")]
    pub success: bool,
    #[serde(default)]
    pub participants: Vec<Participant>,
    #[serde(default)]
    pub locked: bool,
}

/// Request body for kick/mute/unmute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParticipantTargetRequest {
    pub identity: String,
}

/// Response returned by `POST .../mute` and `.../unmute`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ParticipantMuteResponse {
    #[serde(default = "default_true")]
    pub success: bool,
    pub participant_id: String,
    pub muted: bool,
}

/// Response returned by `POST .../mute-all`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct MuteAllResponse {
    #[serde(default = "default_true")]
    pub success: bool,
    #[serde(default)]
    pub muted: i64,
    #[serde(default)]
    pub message: String,
}

/// One raised hand in a call room.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct Hand {
    pub participant_id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub raised_at: i64,
    #[serde(default)]
    pub acknowledged_at: Option<i64>,
    #[serde(default)]
    pub acknowledged_by: Option<String>,
}

/// Wrapper returned by `GET .../raised-hands`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct RaisedHandsResponse {
    #[serde(default = "default_true")]
    pub success: bool,
    #[serde(default)]
    pub raised_hands: Vec<Hand>,
    #[serde(default)]
    pub count: usize,
}

/// Wrapper returned by `POST .../acknowledge-hand`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct HandResponse {
    #[serde(default = "default_true")]
    pub success: bool,
    pub hand: Hand,
}

/// Request body for `POST .../acknowledge-hand`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcknowledgeHandRequest {
    pub user_id: String,
}

/// Request body for `POST .../lower-hand`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LowerHandRequest {
    pub participant_id: String,
}

/// Response returned by `POST .../lower-hand`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct LowerHandResponse {
    #[serde(default = "default_true")]
    pub success: bool,
    #[serde(default)]
    pub lowered: bool,
    #[serde(default)]
    pub message: Option<String>,
}

/// Response returned by `POST .../reset-hands`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct ResetHandsResponse {
    #[serde(default = "default_true")]
    pub success: bool,
    #[serde(default)]
    pub cleared: i64,
    #[serde(default)]
    pub message: String,
}

/// Join instructions embedded in [`TownHallResponse`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct TownHallJoin {
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub path: String,
}

/// Response returned by `GET` and `POST /api/v1/communities/{community_id}/town-hall`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct TownHallResponse {
    #[serde(default = "default_true")]
    pub success: bool,
    pub room_id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub locked: bool,
    #[serde(default)]
    pub participant_count: i64,
    #[serde(default)]
    pub created: bool,
    #[serde(default)]
    pub join: TownHallJoin,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_secrets_in_key_reveal_and_destination_requests() {
        let reveal = KeyRevealResponse {
            success: true,
            config: StreamConfig {
                enabled: true,
                ingest_url: Some("rtmp://ingest.waddles.app/live".to_string()),
                stream_key_set: true,
                stream_key_fingerprint: Some("abcd1234".to_string()),
                stream_key_rotated_at: None,
                video_codec: "h264".to_string(),
                audio_codec: "aac".to_string(),
                ..Default::default()
            },
            stream_key: "wbsk_secret_key_value".to_string(),
        };
        let reveal_dbg = format!("{reveal:?}");
        assert!(!reveal_dbg.contains("wbsk_secret_key_value"));
        assert!(reveal_dbg.contains("<redacted>"));

        let add = AddDestinationRequest {
            platform: "twitch".to_string(),
            rtmp_url: "rtmps://live.twitch.tv/app/secret_path".to_string(),
            stream_key: "live_12345_secret".to_string(), // gitleaks:allow
            ..Default::default()
        };
        let add_dbg = format!("{add:?}");
        assert!(!add_dbg.contains("live_12345_secret"));
        assert!(!add_dbg.contains("secret_path"));
        assert!(add_dbg.contains("<redacted>"));

        let update = UpdateDestinationRequest {
            stream_key: Some("live_updated_secret".to_string()),
            rtmp_url: Some("rtmps://a.rtmp.youtube.com/live2/xyz".to_string()),
            ..Default::default()
        };
        let upd_dbg = format!("{update:?}");
        assert!(!upd_dbg.contains("live_updated_secret"));
        assert!(!upd_dbg.contains("xyz"));
    }

    #[test]
    fn key_reveal_deserializes_camel_case_wire_field() {
        let raw = r#"{
            "success": true,
            "config": {
                "enabled": true,
                "ingest_url": "rtmp://ingest.example/live",
                "stream_key_set": true,
                "stream_key_fingerprint": "1234",
                "stream_key_rotated_at": null,
                "video_codec": "h264",
                "audio_codec": "aac"
            },
            "streamKey": "wbsk_abc"
        }"#;
        let parsed: KeyRevealResponse =
            serde_json::from_str(raw).expect("decode KeyRevealResponse");
        assert_eq!(parsed.stream_key, "wbsk_abc");
        assert!(parsed.config.enabled);
    }
}

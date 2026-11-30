//! [`GazerClient`]: typed async HTTP client for Waddles' `svc-streaming`
//! control plane via `hub-api`.

use std::fmt;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

use crate::config::GazerClientConfig;
use crate::error::{GazerError, parse_error_body};
use crate::models::{
    AcknowledgeHandRequest, AddDestinationRequest, ConfigResponse, CreateRoomRequest,
    CreateStreamConfigRequest, DestinationResponse, DestinationsResponse, Hand, HandResponse,
    KeyRevealResponse, LiveStream, LiveStreamsResponse, LowerHandRequest, LowerHandResponse,
    MessageResponse, MuteAllResponse, ParticipantMuteResponse, ParticipantTargetRequest,
    ParticipantsResponse, RaisedHandsResponse, ResetHandsResponse, RoomInfo, RoomsListResponse,
    StartStreamRequest, StatusResponse, StreamConfig, StreamDestination, StreamStatus,
    ToggleForceCutRequest, TownHallResponse, UpdateDestinationRequest, UpdateRoomRequest,
    UpdateStreamConfigRequest,
};

/// Async REST client for one community's streaming and calls control plane.
#[derive(Clone)]
pub struct GazerClient {
    http: reqwest::Client,
    hub_origin: String,
    community_id: String,
    token: String,
}

impl fmt::Debug for GazerClient {
    /// Formats this value with secrets redacted.
    /// Safe to log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GazerClient")
            .field("hub_origin", &self.hub_origin)
            .field("community_id", &self.community_id)
            .field(
                "token",
                if self.token.is_empty() {
                    &"<empty>"
                } else {
                    &"<redacted>"
                },
            )
            .finish()
    }
}

/// Normalises a hub URL to a bare origin without trailing slashes or paths.
/// Ensures request URLs are built consistently.
fn normalize_hub_origin(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    trimmed
        .strip_suffix("/api/v1")
        .unwrap_or(trimmed)
        .trim_end_matches('/')
        .to_string()
}

/// Validates a value interpolated into a URL path segment.
/// Only `[A-Za-z0-9_-]{1,128}` is accepted, so `..`, `/`, `?`, `#` and `%`
/// can never alter the request path.
fn validate_segment(field: &'static str, value: &str) -> Result<(), GazerError> {
    let ok = (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(GazerError::InvalidPathSegment { field })
    }
}

/// Builds `/calls/rooms/<room_name><tail>` after validating `room_name`.
/// `tail` is a trusted static suffix such as `/lock`.
fn room_path(room_name: &str, tail: &str) -> Result<String, GazerError> {
    validate_segment("room_name", room_name)?;
    Ok(format!("/calls/rooms/{room_name}{tail}"))
}

/// Builds `/streams/destinations/<id><tail>` after validating the id.
/// `tail` is a trusted static suffix such as `/force-cut`.
fn dest_path(destination_id: &str, tail: &str) -> Result<String, GazerError> {
    validate_segment("destination_id", destination_id)?;
    Ok(format!("/streams/destinations/{destination_id}{tail}"))
}

impl GazerClient {
    /// Builds a [`GazerClient`] from `config`. Never touches the network.
    pub fn new(config: GazerClientConfig) -> Result<Self, GazerError> {
        // Empty means "not configured yet"; anything else lands in URL paths.
        if !config.community_id.is_empty() {
            validate_segment("community_id", &config.community_id)?;
        }
        let tls_config = crate::tls::build_tls_config(config.ca_cert_path.as_deref())?;
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls_config)
            .timeout(config.timeout)
            .build()
            .map_err(|err| GazerError::Setup(err.to_string()))?;

        Ok(Self {
            http,
            hub_origin: normalize_hub_origin(&config.hub_url),
            community_id: config.community_id,
            token: config.token,
        })
    }

    /// Returns the community ID this client targets.
    pub fn community_id(&self) -> &str {
        &self.community_id
    }

    /// Builds an admin-API URL for the given path suffix.
    /// Combines the hub origin with the admin prefix.
    fn admin_url(&self, suffix: &str) -> String {
        format!(
            "{}/api/v1/admin/{}{suffix}",
            self.hub_origin, self.community_id
        )
    }

    /// Builds a community-scoped API URL for the given path suffix.
    /// Includes the configured community id.
    fn communities_url(&self, suffix: &str) -> String {
        format!(
            "{}/api/v1/communities/{}{suffix}",
            self.hub_origin, self.community_id
        )
    }

    /// Sends a prepared request and decodes the JSON response into `T`.
    /// Maps non-success statuses onto typed `GazerError` variants.
    async fn execute<T: DeserializeOwned>(
        &self,
        builder: reqwest::RequestBuilder,
    ) -> Result<T, GazerError> {
        let mut req = builder;
        if !self.token.is_empty() {
            req = req.bearer_auth(&self.token);
        }

        let response = req
            .send()
            .await
            .map_err(|err| GazerError::Transport(err.to_string()))?;

        let status = response.status();
        let retry_after_secs = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|val| val.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());

        let bytes = response
            .bytes()
            .await
            .map_err(|err| GazerError::Transport(err.to_string()))?;

        if status.is_success() {
            return serde_json::from_slice::<T>(&bytes)
                .map_err(|err| GazerError::Decode(err.to_string()));
        }

        let body = parse_error_body(&bytes);
        let code = status.as_u16();
        Err(match code {
            401 => GazerError::Unauthorized { body },
            402 => GazerError::PaymentRequired { body },
            403 => GazerError::Forbidden { body },
            404 => GazerError::NotFound { body },
            429 => GazerError::RateLimited {
                retry_after_secs,
                body,
            },
            503 => GazerError::ServiceUnavailable { body },
            _ => GazerError::Status { status: code, body },
        })
    }

    /// Issues a GET to `url` and decodes the JSON body.
    /// Thin wrapper over `execute`.
    async fn get<T: DeserializeOwned>(&self, url: String) -> Result<T, GazerError> {
        self.execute(self.http.get(url)).await
    }

    /// Issues a POST with no body and decodes the JSON response.
    /// Thin wrapper over `execute`.
    async fn post_empty<T: DeserializeOwned>(&self, url: String) -> Result<T, GazerError> {
        self.execute(self.http.post(url).json(&json!({}))).await
    }

    /// Issues a POST with a JSON body and decodes the JSON response.
    /// Thin wrapper over `execute`.
    async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        url: String,
        body: &B,
    ) -> Result<T, GazerError> {
        self.execute(self.http.post(url).json(body)).await
    }

    /// Issues a PATCH with a JSON body and decodes the JSON response.
    /// Thin wrapper over `execute`.
    async fn patch_json<B: Serialize, T: DeserializeOwned>(
        &self,
        url: String,
        body: &B,
    ) -> Result<T, GazerError> {
        self.execute(self.http.patch(url).json(body)).await
    }

    /// Issues a PUT with a JSON body and decodes the JSON response.
    /// Thin wrapper over `execute`.
    async fn put_json<B: Serialize, T: DeserializeOwned>(
        &self,
        url: String,
        body: &B,
    ) -> Result<T, GazerError> {
        self.execute(self.http.put(url).json(body)).await
    }

    /// Issues a DELETE to `url` and decodes the JSON response.
    /// Thin wrapper over `execute`.
    async fn delete<T: DeserializeOwned>(&self, url: String) -> Result<T, GazerError> {
        self.execute(self.http.delete(url)).await
    }

    // ── Stream Config ────────────────────────────────────────────────────────

    /// `GET /api/v1/admin/{community_id}/streams`
    pub async fn get_stream_config(&self) -> Result<Option<StreamConfig>, GazerError> {
        let resp: ConfigResponse = self.get(self.admin_url("/streams")).await?;
        Ok(resp.config)
    }

    /// `POST /api/v1/admin/{community_id}/streams`
    pub async fn create_stream_config(
        &self,
        req: &CreateStreamConfigRequest,
    ) -> Result<KeyRevealResponse, GazerError> {
        self.post_json(self.admin_url("/streams"), req).await
    }

    /// `PUT /api/v1/admin/{community_id}/streams`
    pub async fn update_stream_config(
        &self,
        req: &UpdateStreamConfigRequest,
    ) -> Result<Option<StreamConfig>, GazerError> {
        let resp: ConfigResponse = self.put_json(self.admin_url("/streams"), req).await?;
        Ok(resp.config)
    }

    /// `DELETE /api/v1/admin/{community_id}/streams`
    pub async fn delete_stream_config(&self) -> Result<MessageResponse, GazerError> {
        self.delete(self.admin_url("/streams")).await
    }

    /// `POST /api/v1/admin/{community_id}/streams/key/regenerate`
    pub async fn regenerate_stream_key(&self) -> Result<KeyRevealResponse, GazerError> {
        self.post_empty(self.admin_url("/streams/key/regenerate"))
            .await
    }

    // ── Output Destinations ──────────────────────────────────────────────────

    /// `GET /api/v1/admin/{community_id}/streams/destinations`
    pub async fn list_destinations(&self) -> Result<Vec<StreamDestination>, GazerError> {
        let resp: DestinationsResponse = self.get(self.admin_url("/streams/destinations")).await?;
        Ok(resp.destinations)
    }

    /// `POST /api/v1/admin/{community_id}/streams/destinations`
    pub async fn add_destination(
        &self,
        req: &AddDestinationRequest,
    ) -> Result<StreamDestination, GazerError> {
        let resp: DestinationResponse = self
            .post_json(self.admin_url("/streams/destinations"), req)
            .await?;
        Ok(resp.destination)
    }

    /// `PUT /api/v1/admin/{community_id}/streams/destinations/{destination_id}`
    pub async fn update_destination(
        &self,
        destination_id: &str,
        req: &UpdateDestinationRequest,
    ) -> Result<StreamDestination, GazerError> {
        let path = dest_path(destination_id, "")?;
        let resp: DestinationResponse = self.put_json(self.admin_url(&path), req).await?;
        Ok(resp.destination)
    }

    /// `DELETE /api/v1/admin/{community_id}/streams/destinations/{destination_id}`
    pub async fn remove_destination(
        &self,
        destination_id: &str,
    ) -> Result<MessageResponse, GazerError> {
        let path = dest_path(destination_id, "")?;
        self.delete(self.admin_url(&path)).await
    }

    /// `PUT /api/v1/admin/{community_id}/streams/destinations/{destination_id}/force-cut`
    pub async fn toggle_force_cut(
        &self,
        destination_id: &str,
        force_cut: Option<bool>,
    ) -> Result<StreamDestination, GazerError> {
        let path = dest_path(destination_id, "/force-cut")?;
        let body = ToggleForceCutRequest { force_cut };
        let resp: DestinationResponse = self.put_json(self.admin_url(&path), &body).await?;
        Ok(resp.destination)
    }

    // ── Pipeline & Live Streams ──────────────────────────────────────────────

    /// `GET /api/v1/admin/{community_id}/streams/status`
    pub async fn get_stream_status(&self) -> Result<StreamStatus, GazerError> {
        let resp: StatusResponse = self.get(self.admin_url("/streams/status")).await?;
        Ok(resp.status)
    }

    /// `POST /api/v1/admin/{community_id}/streams/start`
    pub async fn start_stream(
        &self,
        req: &StartStreamRequest,
    ) -> Result<StatusResponse, GazerError> {
        self.post_json(self.admin_url("/streams/start"), req).await
    }

    /// `POST /api/v1/admin/{community_id}/streams/stop`
    pub async fn stop_stream(&self) -> Result<StatusResponse, GazerError> {
        self.post_empty(self.admin_url("/streams/stop")).await
    }

    /// `GET /api/v1/communities/{community_id}/streams`
    pub async fn list_live_streams(&self) -> Result<Vec<LiveStream>, GazerError> {
        let resp: LiveStreamsResponse = self.get(self.communities_url("/streams")).await?;
        Ok(resp.streams)
    }

    /// `GET /api/v1/communities/{community_id}/streams/featured`
    pub async fn list_featured_streams(&self) -> Result<Vec<LiveStream>, GazerError> {
        let resp: LiveStreamsResponse = self.get(self.communities_url("/streams/featured")).await?;
        Ok(resp.streams)
    }

    // ── Calls / Rooms ────────────────────────────────────────────────────────

    /// `GET /api/v1/admin/{community_id}/calls/rooms`
    pub async fn list_rooms(&self) -> Result<Vec<RoomInfo>, GazerError> {
        let resp: RoomsListResponse = self.get(self.admin_url("/calls/rooms")).await?;
        Ok(resp.rooms)
    }

    /// `GET /api/v1/admin/{community_id}/calls/rooms/{room_name}`
    pub async fn get_room(&self, room_name: &str) -> Result<RoomInfo, GazerError> {
        let path = room_path(room_name, "")?;
        self.get(self.admin_url(&path)).await
    }

    /// `POST /api/v1/admin/{community_id}/calls/rooms`
    pub async fn create_room(&self, req: &CreateRoomRequest) -> Result<RoomInfo, GazerError> {
        self.post_json(self.admin_url("/calls/rooms"), req).await
    }

    /// `PATCH /api/v1/admin/{community_id}/calls/rooms/{room_name}`
    pub async fn update_room(
        &self,
        room_name: &str,
        req: &UpdateRoomRequest,
    ) -> Result<RoomInfo, GazerError> {
        let path = room_path(room_name, "")?;
        self.patch_json(self.admin_url(&path), req).await
    }

    /// `DELETE /api/v1/admin/{community_id}/calls/rooms/{room_name}`
    pub async fn delete_room(&self, room_name: &str) -> Result<MessageResponse, GazerError> {
        let path = room_path(room_name, "")?;
        self.delete(self.admin_url(&path)).await
    }

    /// `POST /api/v1/admin/{community_id}/calls/rooms/{room_name}/lock`
    pub async fn lock_room(&self, room_name: &str) -> Result<MessageResponse, GazerError> {
        let path = room_path(room_name, "/lock")?;
        self.post_empty(self.admin_url(&path)).await
    }

    /// `POST /api/v1/admin/{community_id}/calls/rooms/{room_name}/unlock`
    pub async fn unlock_room(&self, room_name: &str) -> Result<MessageResponse, GazerError> {
        let path = room_path(room_name, "/unlock")?;
        self.post_empty(self.admin_url(&path)).await
    }

    /// `GET /api/v1/admin/{community_id}/calls/rooms/{room_name}/participants`
    pub async fn list_participants(
        &self,
        room_name: &str,
    ) -> Result<ParticipantsResponse, GazerError> {
        let path = room_path(room_name, "/participants")?;
        self.get(self.admin_url(&path)).await
    }

    /// `POST /api/v1/admin/{community_id}/calls/rooms/{room_name}/kick`
    pub async fn kick_participant(
        &self,
        room_name: &str,
        identity: &str,
    ) -> Result<MessageResponse, GazerError> {
        let path = room_path(room_name, "/kick")?;
        let body = ParticipantTargetRequest {
            identity: identity.to_string(),
        };
        self.post_json(self.admin_url(&path), &body).await
    }

    /// `POST /api/v1/admin/{community_id}/calls/rooms/{room_name}/mute`
    pub async fn mute_participant(
        &self,
        room_name: &str,
        identity: &str,
    ) -> Result<ParticipantMuteResponse, GazerError> {
        let path = room_path(room_name, "/mute")?;
        let body = ParticipantTargetRequest {
            identity: identity.to_string(),
        };
        self.post_json(self.admin_url(&path), &body).await
    }

    /// `POST /api/v1/admin/{community_id}/calls/rooms/{room_name}/unmute`
    pub async fn unmute_participant(
        &self,
        room_name: &str,
        identity: &str,
    ) -> Result<ParticipantMuteResponse, GazerError> {
        let path = room_path(room_name, "/unmute")?;
        let body = ParticipantTargetRequest {
            identity: identity.to_string(),
        };
        self.post_json(self.admin_url(&path), &body).await
    }

    /// `POST /api/v1/admin/{community_id}/calls/rooms/{room_name}/mute-all`
    pub async fn mute_all(&self, room_name: &str) -> Result<MuteAllResponse, GazerError> {
        let path = room_path(room_name, "/mute-all")?;
        self.post_empty(self.admin_url(&path)).await
    }

    /// `GET /api/v1/admin/{community_id}/calls/rooms/{room_name}/raised-hands`
    pub async fn list_hands(&self, room_name: &str) -> Result<RaisedHandsResponse, GazerError> {
        let path = room_path(room_name, "/raised-hands")?;
        self.get(self.admin_url(&path)).await
    }

    /// `POST /api/v1/admin/{community_id}/calls/rooms/{room_name}/acknowledge-hand`
    pub async fn acknowledge_hand(
        &self,
        room_name: &str,
        user_id: &str,
    ) -> Result<Hand, GazerError> {
        let path = room_path(room_name, "/acknowledge-hand")?;
        let body = AcknowledgeHandRequest {
            user_id: user_id.to_string(),
        };
        let resp: HandResponse = self.post_json(self.admin_url(&path), &body).await?;
        Ok(resp.hand)
    }

    /// `POST /api/v1/admin/{community_id}/calls/rooms/{room_name}/lower-hand`
    pub async fn lower_hand(
        &self,
        room_name: &str,
        participant_id: &str,
    ) -> Result<LowerHandResponse, GazerError> {
        let path = room_path(room_name, "/lower-hand")?;
        let body = LowerHandRequest {
            participant_id: participant_id.to_string(),
        };
        self.post_json(self.admin_url(&path), &body).await
    }

    /// `POST /api/v1/admin/{community_id}/calls/rooms/{room_name}/reset-hands`
    pub async fn reset_hands(&self, room_name: &str) -> Result<ResetHandsResponse, GazerError> {
        let path = room_path(room_name, "/reset-hands")?;
        self.post_empty(self.admin_url(&path)).await
    }

    /// `GET /api/v1/communities/{community_id}/town-hall`
    pub async fn get_town_hall(&self) -> Result<TownHallResponse, GazerError> {
        self.get(self.communities_url("/town-hall")).await
    }

    /// `POST /api/v1/communities/{community_id}/town-hall`
    pub async fn ensure_town_hall(&self) -> Result<TownHallResponse, GazerError> {
        self.post_empty(self.communities_url("/town-hall")).await
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn path_segments_reject_traversal_and_delimiters() {
        for bad in ["../x", "a/b", "a?b", "%2e", "..", ".", "", "a#b", "a b"] {
            assert!(room_path(bad, "").is_err(), "room {bad:?}");
            assert!(dest_path(bad, "/force-cut").is_err(), "dest {bad:?}");
            assert!(
                validate_segment("community_id", bad).is_err(),
                "comm {bad:?}"
            );
        }
        assert!(room_path(&"a".repeat(129), "").is_err());
        assert_eq!(
            room_path("Main_room-1", "/lock").unwrap(),
            "/calls/rooms/Main_room-1/lock"
        );
    }

    #[tokio::test]
    async fn client_calls_with_hostile_ids_fail_before_any_request() {
        let client = GazerClient::new(GazerClientConfig {
            hub_url: "http://127.0.0.1:1".into(),
            community_id: "c1".into(),
            token: "t".into(),
            ca_cert_path: None,
            timeout: std::time::Duration::from_secs(1),
        })
        .unwrap();
        let err = client.get_room("../x").await.unwrap_err();
        assert!(matches!(
            err,
            GazerError::InvalidPathSegment { field: "room_name" }
        ));
        let err = client.remove_destination("a/b").await.unwrap_err();
        assert!(matches!(
            err,
            GazerError::InvalidPathSegment {
                field: "destination_id"
            }
        ));
        let bad = GazerClient::new(GazerClientConfig {
            hub_url: "http://x".into(),
            community_id: "../x".into(),
            token: String::new(),
            ca_cert_path: None,
            timeout: std::time::Duration::from_secs(1),
        });
        assert!(matches!(
            bad,
            Err(GazerError::InvalidPathSegment {
                field: "community_id"
            })
        ));
    }

    use super::*;
    use wiremock::matchers::{bearer_token, body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const COMM_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
    const TOKEN: &str = "wdl_c_testtoken123";

    fn test_client(server: &MockServer) -> GazerClient {
        GazerClient::new(GazerClientConfig {
            hub_url: format!("{}/api/v1/", server.uri()),
            community_id: COMM_ID.to_string(),
            token: TOKEN.to_string(),
            ..Default::default()
        })
        .expect("build GazerClient")
    }

    #[test]
    fn client_debug_redacts_token() {
        let client = GazerClient::new(GazerClientConfig {
            hub_url: "https://waddles.app".to_string(),
            community_id: COMM_ID.to_string(),
            token: "secret_token_xyz".to_string(),
            ..Default::default()
        })
        .expect("build client");
        let dbg = format!("{client:?}");
        assert!(!dbg.contains("secret_token_xyz"));
        assert!(dbg.contains("<redacted>"));
    }

    #[tokio::test]
    async fn stream_config_endpoints_round_trip() {
        let server = MockServer::start().await;
        let client = test_client(&server);

        Mock::given(method("GET"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/streams")))
            .and(bearer_token(TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "config": {
                    "enabled": true,
                    "ingest_url": "rtmp://ingest.waddles.app/live",
                    "stream_key_set": true,
                    "stream_key_fingerprint": "deadbeef",
                    "video_codec": "h264",
                    "audio_codec": "aac"
                }
            })))
            .mount(&server)
            .await;

        let cfg = client
            .get_stream_config()
            .await
            .expect("get_stream_config")
            .expect("some config");
        assert!(cfg.enabled);
        assert_eq!(cfg.stream_key_fingerprint.as_deref(), Some("deadbeef"));

        Mock::given(method("POST"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/streams")))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "success": true,
                "config": { "enabled": true, "stream_key_set": true, "video_codec": "h264", "audio_codec": "aac" },
                "streamKey": "wbsk_created_key"
            })))
            .mount(&server)
            .await;

        let created = client
            .create_stream_config(&CreateStreamConfigRequest::default())
            .await
            .expect("create_stream_config");
        assert_eq!(created.stream_key, "wbsk_created_key");

        Mock::given(method("PUT"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/streams")))
            .and(body_json(json!({ "enabled": false })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "config": { "enabled": false, "stream_key_set": true, "video_codec": "h264", "audio_codec": "aac" }
            })))
            .mount(&server)
            .await;

        let updated = client
            .update_stream_config(&UpdateStreamConfigRequest {
                enabled: Some(false),
                ..Default::default()
            })
            .await
            .expect("update_stream_config")
            .expect("config");
        assert!(!updated.enabled);

        Mock::given(method("POST"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/streams/key/regenerate")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "config": { "enabled": true, "stream_key_set": true, "video_codec": "h264", "audio_codec": "aac" },
                "streamKey": "wbsk_rotated_key"
            })))
            .mount(&server)
            .await;

        let rotated = client
            .regenerate_stream_key()
            .await
            .expect("regenerate_stream_key");
        assert_eq!(rotated.stream_key, "wbsk_rotated_key");

        Mock::given(method("DELETE"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/streams")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "message": "Deleted"
            })))
            .mount(&server)
            .await;

        let deleted = client
            .delete_stream_config()
            .await
            .expect("delete_stream_config");
        assert!(deleted.success);
    }

    #[tokio::test]
    async fn destination_endpoints_round_trip() {
        let server = MockServer::start().await;
        let client = test_client(&server);

        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/admin/{COMM_ID}/streams/destinations"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "destinations": [{
                    "id": "dest-1",
                    "platform": "twitch",
                    "rtmp_url": "rtmps://live.twitch.tv",
                    "max_resolution": "1080p",
                    "video_codec": "h264",
                    "enabled": true,
                    "force_cut": false
                }]
            })))
            .mount(&server)
            .await;

        let list = client.list_destinations().await.expect("list_destinations");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "dest-1");

        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/admin/{COMM_ID}/streams/destinations"
            )))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "success": true,
                "destination": {
                    "id": "dest-2",
                    "platform": "youtube",
                    "rtmp_url": "rtmps://a.rtmp.youtube.com",
                    "max_resolution": "1080p",
                    "video_codec": "h264",
                    "enabled": true,
                    "force_cut": false
                }
            })))
            .mount(&server)
            .await;

        let added = client
            .add_destination(&AddDestinationRequest {
                platform: "youtube".to_string(),
                rtmp_url: "rtmps://a.rtmp.youtube.com/live2".to_string(),
                stream_key: "yt-secret".to_string(),
                ..Default::default()
            })
            .await
            .expect("add_destination");
        assert_eq!(added.id, "dest-2");

        Mock::given(method("PUT"))
            .and(path(format!(
                "/api/v1/admin/{COMM_ID}/streams/destinations/dest-2"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "destination": {
                    "id": "dest-2",
                    "platform": "youtube",
                    "rtmp_url": "rtmps://a.rtmp.youtube.com",
                    "max_resolution": "720p",
                    "video_codec": "h264",
                    "enabled": false,
                    "force_cut": false
                }
            })))
            .mount(&server)
            .await;

        let updated = client
            .update_destination(
                "dest-2",
                &UpdateDestinationRequest {
                    enabled: Some(false),
                    max_resolution: Some("720p".to_string()),
                    ..Default::default()
                },
            )
            .await
            .expect("update_destination");
        assert!(!updated.enabled);
        assert_eq!(updated.max_resolution, "720p");

        Mock::given(method("PUT"))
            .and(path(format!(
                "/api/v1/admin/{COMM_ID}/streams/destinations/dest-2/force-cut"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "destination": {
                    "id": "dest-2",
                    "platform": "youtube",
                    "rtmp_url": "rtmps://a.rtmp.youtube.com",
                    "max_resolution": "720p",
                    "video_codec": "h264",
                    "enabled": false,
                    "force_cut": true
                }
            })))
            .mount(&server)
            .await;

        let cut = client
            .toggle_force_cut("dest-2", Some(true))
            .await
            .expect("toggle_force_cut");
        assert!(cut.force_cut);

        Mock::given(method("DELETE"))
            .and(path(format!(
                "/api/v1/admin/{COMM_ID}/streams/destinations/dest-2"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "message": "Removed"
            })))
            .mount(&server)
            .await;

        let removed = client
            .remove_destination("dest-2")
            .await
            .expect("remove_destination");
        assert!(removed.success);
    }

    #[tokio::test]
    async fn pipeline_and_live_endpoints_round_trip() {
        let server = MockServer::start().await;
        let client = test_client(&server);

        Mock::given(method("GET"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/streams/status")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "status": { "is_streaming": true, "destinations_enabled": 2, "transcode_applied": false }
            })))
            .mount(&server)
            .await;

        let st = client.get_stream_status().await.expect("get_stream_status");
        assert!(st.is_streaming);
        assert_eq!(st.destinations_enabled, 2);

        Mock::given(method("POST"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/streams/start")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "status": { "is_streaming": true, "session_id": "sess-1" }
            })))
            .mount(&server)
            .await;
        let started = client
            .start_stream(&StartStreamRequest::default())
            .await
            .expect("start_stream");
        assert_eq!(started.status.session_id.as_deref(), Some("sess-1"));

        Mock::given(method("POST"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/streams/stop")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "status": { "is_streaming": false }
            })))
            .mount(&server)
            .await;
        let stopped = client.stop_stream().await.expect("stop_stream");
        assert!(!stopped.status.is_streaming);

        Mock::given(method("GET"))
            .and(path(format!("/api/v1/communities/{COMM_ID}/streams")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "streams": [{ "entity_id": "e-1", "title": "Live Now", "viewer_count": 42, "is_live": true }]
            })))
            .mount(&server)
            .await;
        let live = client.list_live_streams().await.expect("list_live_streams");
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].viewer_count, 42);

        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/communities/{COMM_ID}/streams/featured"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "streams": []
            })))
            .mount(&server)
            .await;
        let featured = client
            .list_featured_streams()
            .await
            .expect("list_featured_streams");
        assert!(featured.is_empty());
    }

    #[tokio::test]
    async fn rooms_participants_hands_and_town_hall_round_trip() {
        let server = MockServer::start().await;
        let client = test_client(&server);

        Mock::given(method("GET"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/calls/rooms")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "rooms": [{ "room_id": "main", "locked": false, "participant_count": 3 }]
            })))
            .mount(&server)
            .await;
        let rooms = client.list_rooms().await.expect("list_rooms");
        assert_eq!(rooms.len(), 1);
        assert_eq!(rooms[0].room_id, "main");

        Mock::given(method("GET"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/calls/rooms/main")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "room_id": "main",
                "locked": false
            })))
            .mount(&server)
            .await;
        let room = client.get_room("main").await.expect("get_room");
        assert_eq!(room.room_id, "main");

        Mock::given(method("POST"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/calls/rooms")))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "success": true,
                "room_id": "stage",
                "locked": false,
                "max_participants": 50
            })))
            .mount(&server)
            .await;
        let created = client
            .create_room(&CreateRoomRequest {
                room_name: "stage".to_string(),
                max_participants: Some(50),
            })
            .await
            .expect("create_room");
        assert_eq!(created.room_id, "stage");

        Mock::given(method("PATCH"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/calls/rooms/stage")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "room_id": "stage",
                "label": "Main Stage",
                "locked": true
            })))
            .mount(&server)
            .await;
        let patched = client
            .update_room(
                "stage",
                &UpdateRoomRequest {
                    label: Some("Main Stage".to_string()),
                    locked: Some(true),
                    ..Default::default()
                },
            )
            .await
            .expect("update_room");
        assert!(patched.locked);

        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/admin/{COMM_ID}/calls/rooms/stage/lock"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"success": true, "message": "Room locked"})),
            )
            .mount(&server)
            .await;
        assert!(client.lock_room("stage").await.expect("lock_room").success);

        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/admin/{COMM_ID}/calls/rooms/stage/unlock"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"success": true, "message": "Room unlocked"})),
            )
            .mount(&server)
            .await;
        assert!(
            client
                .unlock_room("stage")
                .await
                .expect("unlock_room")
                .success
        );

        Mock::given(method("GET"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/calls/rooms/stage/participants")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "locked": false,
                "participants": [{ "participant_id": "p-1", "display_name": "Alice", "muted": false }]
            })))
            .mount(&server)
            .await;
        let parts = client
            .list_participants("stage")
            .await
            .expect("list_participants");
        assert_eq!(parts.participants.len(), 1);

        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/admin/{COMM_ID}/calls/rooms/stage/kick"
            )))
            .and(body_json(json!({"identity": "p-1"})))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"success": true, "message": "Participant removed"})),
            )
            .mount(&server)
            .await;
        assert!(
            client
                .kick_participant("stage", "p-1")
                .await
                .expect("kick")
                .success
        );

        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/admin/{COMM_ID}/calls/rooms/stage/mute"
            )))
            .and(body_json(json!({"identity": "p-1"})))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(
                    json!({"success": true, "participant_id": "p-1", "muted": true}),
                ),
            )
            .mount(&server)
            .await;
        assert!(
            client
                .mute_participant("stage", "p-1")
                .await
                .expect("mute")
                .muted
        );

        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/admin/{COMM_ID}/calls/rooms/stage/unmute"
            )))
            .and(body_json(json!({"identity": "p-1"})))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(
                    json!({"success": true, "participant_id": "p-1", "muted": false}),
                ),
            )
            .mount(&server)
            .await;
        assert!(
            !client
                .unmute_participant("stage", "p-1")
                .await
                .expect("unmute")
                .muted
        );

        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/admin/{COMM_ID}/calls/rooms/stage/mute-all"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"success": true, "muted": 4, "message": "All muted"})),
            )
            .mount(&server)
            .await;
        assert_eq!(client.mute_all("stage").await.expect("mute_all").muted, 4);

        Mock::given(method("GET"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/calls/rooms/stage/raised-hands")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "raised_hands": [{ "participant_id": "p-1", "display_name": "Alice", "raised_at": 100 }],
                "count": 1
            })))
            .mount(&server)
            .await;
        assert_eq!(
            client.list_hands("stage").await.expect("list_hands").count,
            1
        );

        Mock::given(method("POST"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/calls/rooms/stage/acknowledge-hand")))
            .and(body_json(json!({"user_id": "p-1"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "hand": { "participant_id": "p-1", "display_name": "Alice", "raised_at": 100, "acknowledged_at": 105 }
            })))
            .mount(&server)
            .await;
        assert_eq!(
            client
                .acknowledge_hand("stage", "p-1")
                .await
                .expect("ack")
                .acknowledged_at,
            Some(105)
        );

        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/admin/{COMM_ID}/calls/rooms/stage/lower-hand"
            )))
            .and(body_json(json!({"participant_id": "p-1"})))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"success": true, "lowered": true})),
            )
            .mount(&server)
            .await;
        assert!(
            client
                .lower_hand("stage", "p-1")
                .await
                .expect("lower_hand")
                .lowered
        );

        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/admin/{COMM_ID}/calls/rooms/stage/reset-hands"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"success": true, "cleared": 2, "message": "Cleared"})),
            )
            .mount(&server)
            .await;
        assert_eq!(
            client
                .reset_hands("stage")
                .await
                .expect("reset_hands")
                .cleared,
            2
        );

        Mock::given(method("DELETE"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/calls/rooms/stage")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"success": true, "message": "Room deleted"})),
            )
            .mount(&server)
            .await;
        assert!(
            client
                .delete_room("stage")
                .await
                .expect("delete_room")
                .success
        );

        Mock::given(method("GET"))
            .and(path(format!("/api/v1/communities/{COMM_ID}/town-hall")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "room_id": "town-hall",
                "label": "Town Hall",
                "locked": false,
                "participant_count": 10,
                "created": false,
                "join": { "method": "POST", "path": "/api/v1/community/x/interact/voice/rooms/town-hall/join" }
            })))
            .mount(&server)
            .await;
        assert_eq!(
            client.get_town_hall().await.expect("get_town_hall").room_id,
            "town-hall"
        );

        Mock::given(method("POST"))
            .and(path(format!("/api/v1/communities/{COMM_ID}/town-hall")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "room_id": "town-hall",
                "label": "Town Hall",
                "locked": false,
                "participant_count": 0,
                "created": true,
                "join": { "method": "POST", "path": "/api/v1/community/x/interact/voice/rooms/town-hall/join" }
            })))
            .mount(&server)
            .await;
        assert!(
            client
                .ensure_town_hall()
                .await
                .expect("ensure_town_hall")
                .created
        );
    }

    #[tokio::test]
    async fn maps_http_error_statuses_to_typed_variants() {
        let server = MockServer::start().await;
        let client = test_client(&server);

        let cases = [
            (401, "Unauthorized"),
            (402, "PaymentRequired"),
            (403, "Forbidden"),
            (404, "NotFound"),
            (429, "RateLimited"),
            (503, "ServiceUnavailable"),
        ];

        for (status, expected_kind) in cases {
            server.reset().await;
            let mut resp = ResponseTemplate::new(status)
                .set_body_json(json!({"success": false, "error": format!("err {status}")}));
            if status == 429 {
                resp = resp.insert_header("Retry-After", "15");
            }
            Mock::given(method("GET"))
                .and(path(format!("/api/v1/admin/{COMM_ID}/streams/status")))
                .respond_with(resp)
                .mount(&server)
                .await;

            let err = client.get_stream_status().await.expect_err("must fail");
            assert_eq!(err.status_code(), Some(status));
            match (expected_kind, &err) {
                ("Unauthorized", GazerError::Unauthorized { .. }) => {}
                ("PaymentRequired", GazerError::PaymentRequired { .. }) => {}
                ("Forbidden", GazerError::Forbidden { .. }) => {}
                ("NotFound", GazerError::NotFound { .. }) => {}
                (
                    "RateLimited",
                    GazerError::RateLimited {
                        retry_after_secs: Some(15),
                        ..
                    },
                ) => {}
                ("ServiceUnavailable", GazerError::ServiceUnavailable { .. }) => {}
                _ => panic!("unexpected error variant for {status}: {err:?}"),
            }
        }
    }
}

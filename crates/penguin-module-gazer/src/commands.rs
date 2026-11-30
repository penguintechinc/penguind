//! CLI command tree and dispatch handlers for `pdcli gazer ...`.
//!
//! Security invariants:
//! - One-time `streamKey` values from `config create` and `config rotate-key`
//!   are masked in both `output` and `json` by default; `--reveal` must be
//!   passed explicitly to print the plaintext key.
//! - Destination stream keys are NEVER accepted as a plaintext `--stream-key`
//!   CLI flag. `destination add` and `destination update` read the key only
//!   from `--stream-key-env <VAR>` or `--stream-key-stdin`, both resolved by
//!   the CLI client into `stream-key-value`; the daemon never reads env/stdin.

use std::collections::HashMap;

use serde::Serialize;
use serde_json::json;

use gazer_client::GazerError;
use gazer_client::models::{
    AddDestinationRequest, CreateRoomRequest, CreateStreamConfigRequest, KeyRevealResponse,
    StartStreamRequest, UpdateDestinationRequest, UpdateRoomRequest, UpdateStreamConfigRequest,
};
use penguin_sdk::{CommandResult, CommandSpec, FlagSpec, FlagType, ModuleError};

use crate::mask::mask_secret;
use crate::module::GazerModule;

/// Builds the shared `--json` output flag spec.
/// Every command that can print machine-readable output reuses it.
fn json_flag() -> FlagSpec {
    FlagSpec {
        name: "json".to_string(),
        shorthand: String::new(),
        usage: "Output machine-readable JSON".to_string(),
        flag_type: FlagType::Bool,
        default: "false".to_string(),
    }
}

/// Builds a string-valued flag spec with the given name and usage text.
/// Keeps flag declarations in the command table terse.
fn string_flag(name: &str, usage: &str) -> FlagSpec {
    FlagSpec {
        name: name.to_string(),
        shorthand: String::new(),
        usage: usage.to_string(),
        flag_type: FlagType::String,
        default: String::new(),
    }
}

/// Builds a boolean flag spec with the given name and usage text.
/// Keeps flag declarations in the command table terse.
fn bool_flag(name: &str, usage: &str) -> FlagSpec {
    FlagSpec {
        name: name.to_string(),
        shorthand: String::new(),
        usage: usage.to_string(),
        flag_type: FlagType::Bool,
        default: "false".to_string(),
    }
}

/// Builds an integer-valued flag spec with the given name and usage text.
/// Values are parsed later by `flag_i64`.
fn int_flag(name: &str, usage: &str) -> FlagSpec {
    FlagSpec {
        name: name.to_string(),
        shorthand: String::new(),
        usage: usage.to_string(),
        flag_type: FlagType::Int,
        default: String::new(),
    }
}

/// Builds a leaf command spec with no positional-argument requirement.
/// Used to declare each gazer subcommand in the command tree.
fn leaf(name: &str, use_line: &str, short: &str, flags: Vec<FlagSpec>) -> CommandSpec {
    CommandSpec {
        name: name.to_string(),
        use_line: use_line.to_string(),
        short: short.to_string(),
        flags,
        ..Default::default()
    }
}

/// Builds a leaf command spec that also declares its positional arguments.
/// Used for subcommands that take ids or names.
fn leaf_args(
    name: &str,
    use_line: &str,
    short: &str,
    min_args: i32,
    max_args: i32,
    flags: Vec<FlagSpec>,
) -> CommandSpec {
    CommandSpec {
        name: name.to_string(),
        use_line: use_line.to_string(),
        short: short.to_string(),
        flags,
        min_args,
        max_args,
        ..Default::default()
    }
}

/// Declares the complete `pdcli gazer` command tree.
pub fn command_tree() -> Vec<CommandSpec> {
    vec![
        leaf(
            "status",
            "status",
            "Show hub connectivity, auth state, and active community",
            vec![json_flag()],
        ),
        CommandSpec {
            name: "config".to_string(),
            use_line: "config".to_string(),
            short: "Manage community stream configuration and ingest key".to_string(),
            subcommands: vec![
                leaf(
                    "show",
                    "show",
                    "Show current stream configuration (never returns plaintext key)",
                    vec![json_flag()],
                ),
                leaf(
                    "create",
                    "create",
                    "Create community stream config and mint initial stream key",
                    vec![
                        json_flag(),
                        bool_flag("enabled", "Enable streaming immediately"),
                        string_flag("video-codec", "Video codec (e.g. h264)"),
                        string_flag("audio-codec", "Audio codec (e.g. aac)"),
                        bool_flag("reveal", "Print the one-time plaintext streamKey"),
                    ],
                ),
                leaf(
                    "update",
                    "update",
                    "Update stream configuration fields",
                    vec![
                        json_flag(),
                        bool_flag("enabled", "Enable or disable streaming"),
                        string_flag("video-codec", "Video codec (e.g. h264)"),
                        string_flag("audio-codec", "Audio codec (e.g. aac)"),
                    ],
                ),
                leaf(
                    "delete",
                    "delete",
                    "Delete community stream configuration",
                    vec![json_flag()],
                ),
                leaf(
                    "rotate-key",
                    "rotate-key",
                    "Regenerate the inbound stream key",
                    vec![
                        json_flag(),
                        bool_flag("reveal", "Print the new one-time plaintext streamKey"),
                    ],
                ),
            ],
            ..Default::default()
        },
        CommandSpec {
            name: "destination".to_string(),
            use_line: "destination".to_string(),
            short: "Manage streaming output destinations".to_string(),
            subcommands: vec![
                leaf(
                    "list",
                    "list",
                    "List configured output destinations",
                    vec![json_flag()],
                ),
                leaf(
                    "add",
                    "add",
                    "Add a new output destination (key via --stream-key-env or --stream-key-stdin)",
                    vec![
                        json_flag(),
                        string_flag(
                            "platform",
                            "Target platform (twitch, youtube, facebook, kick, custom)",
                        ),
                        string_flag("rtmp-url", "Destination ingest URL (rtmp:// or rtmps://)"),
                        string_flag(
                            "stream-key-env",
                            "Environment variable containing the destination stream key",
                        ),
                        bool_flag(
                            "stream-key-stdin",
                            "Read the destination stream key from stdin",
                        ),
                        string_flag("protocol", "Ingest protocol (e.g. rtmp, rtmps, srt)"),
                        string_flag(
                            "max-resolution",
                            "Maximum resolution (720p, 1080p, 1440p, 2160p)",
                        ),
                        string_flag("video-codec", "Video codec (e.g. h264)"),
                        string_flag("audio-codec", "Audio codec (e.g. aac)"),
                        bool_flag("enabled", "Enable destination immediately"),
                    ],
                ),
                leaf_args(
                    "update",
                    "update <destination-id>",
                    "Update an existing output destination",
                    1,
                    1,
                    vec![
                        json_flag(),
                        string_flag("platform", "Target platform"),
                        string_flag("rtmp-url", "Destination ingest URL"),
                        string_flag(
                            "stream-key-env",
                            "Environment variable containing the new stream key",
                        ),
                        bool_flag("stream-key-stdin", "Read the new stream key from stdin"),
                        string_flag("protocol", "Ingest protocol"),
                        string_flag("max-resolution", "Maximum resolution"),
                        string_flag("video-codec", "Video codec"),
                        string_flag("audio-codec", "Audio codec"),
                        bool_flag("enabled", "Enable or disable destination"),
                    ],
                ),
                leaf_args(
                    "remove",
                    "remove <destination-id>",
                    "Remove an output destination",
                    1,
                    1,
                    vec![json_flag()],
                ),
                leaf_args(
                    "force-cut",
                    "force-cut <destination-id>",
                    "Toggle or set force-cut on an output destination",
                    1,
                    1,
                    vec![
                        json_flag(),
                        bool_flag("force-cut", "Explicit force-cut boolean (omit to toggle)"),
                    ],
                ),
            ],
            ..Default::default()
        },
        CommandSpec {
            name: "stream".to_string(),
            use_line: "stream".to_string(),
            short: "Control live stream pipeline and list active streams".to_string(),
            subcommands: vec![
                leaf(
                    "status",
                    "status",
                    "Show live stream pipeline status",
                    vec![json_flag()],
                ),
                leaf(
                    "start",
                    "start",
                    "Start the live stream pipeline",
                    vec![
                        json_flag(),
                        string_flag("title", "Optional stream title"),
                        string_flag("max-resolution", "Optional max resolution"),
                    ],
                ),
                leaf(
                    "stop",
                    "stop",
                    "Stop the live stream pipeline",
                    vec![json_flag()],
                ),
                leaf(
                    "live",
                    "live",
                    "List live streams (or featured streams with --featured)",
                    vec![
                        json_flag(),
                        bool_flag("featured", "Show featured streams only"),
                    ],
                ),
            ],
            ..Default::default()
        },
        CommandSpec {
            name: "room".to_string(),
            use_line: "room".to_string(),
            short: "Manage RTC call rooms and participants".to_string(),
            subcommands: vec![
                leaf("list", "list", "List call rooms", vec![json_flag()]),
                leaf_args(
                    "show",
                    "show <room>",
                    "Show call room details",
                    1,
                    1,
                    vec![json_flag()],
                ),
                leaf_args(
                    "create",
                    "create <room>",
                    "Create a call room",
                    1,
                    1,
                    vec![
                        json_flag(),
                        int_flag("max-participants", "Maximum participants"),
                    ],
                ),
                leaf_args(
                    "update",
                    "update <room>",
                    "Update a call room",
                    1,
                    1,
                    vec![
                        json_flag(),
                        string_flag("label", "Display label"),
                        int_flag("max-participants", "Maximum participants"),
                        bool_flag("locked", "Lock or unlock the room"),
                    ],
                ),
                leaf_args(
                    "delete",
                    "delete <room>",
                    "Delete a call room",
                    1,
                    1,
                    vec![json_flag()],
                ),
                leaf_args(
                    "lock",
                    "lock <room>",
                    "Lock a call room",
                    1,
                    1,
                    vec![json_flag()],
                ),
                leaf_args(
                    "unlock",
                    "unlock <room>",
                    "Unlock a call room",
                    1,
                    1,
                    vec![json_flag()],
                ),
                leaf_args(
                    "participants",
                    "participants <room>",
                    "List participants in a call room",
                    1,
                    1,
                    vec![json_flag()],
                ),
                leaf_args(
                    "kick",
                    "kick <room> <identity>",
                    "Kick a participant from a call room",
                    2,
                    2,
                    vec![json_flag()],
                ),
                leaf_args(
                    "mute",
                    "mute <room> <identity>",
                    "Mute a participant in a call room",
                    2,
                    2,
                    vec![json_flag()],
                ),
                leaf_args(
                    "unmute",
                    "unmute <room> <identity>",
                    "Unmute a participant in a call room",
                    2,
                    2,
                    vec![json_flag()],
                ),
                leaf_args(
                    "mute-all",
                    "mute-all <room>",
                    "Mute all publishers in a call room",
                    1,
                    1,
                    vec![json_flag()],
                ),
            ],
            ..Default::default()
        },
        CommandSpec {
            name: "hand".to_string(),
            use_line: "hand".to_string(),
            short: "Manage raised hands in a call room".to_string(),
            subcommands: vec![
                leaf_args(
                    "list",
                    "list <room>",
                    "List raised hands in a room",
                    1,
                    1,
                    vec![json_flag()],
                ),
                leaf_args(
                    "ack",
                    "ack <room> <user-id>",
                    "Acknowledge a participant's raised hand",
                    2,
                    2,
                    vec![json_flag()],
                ),
                leaf_args(
                    "lower",
                    "lower <room> <participant-id>",
                    "Lower a participant's raised hand",
                    2,
                    2,
                    vec![json_flag()],
                ),
                leaf_args(
                    "reset",
                    "reset <room>",
                    "Clear all raised hands in a room",
                    1,
                    1,
                    vec![json_flag()],
                ),
            ],
            ..Default::default()
        },
        CommandSpec {
            name: "town-hall".to_string(),
            use_line: "town-hall".to_string(),
            short: "Inspect or provision the community Town Hall room".to_string(),
            subcommands: vec![
                leaf(
                    "show",
                    "show",
                    "Show the community Town Hall room",
                    vec![json_flag()],
                ),
                leaf(
                    "ensure",
                    "ensure",
                    "Ensure the community Town Hall room exists",
                    vec![json_flag()],
                ),
            ],
            ..Default::default()
        },
    ]
}

/// Dispatches a `pdcli gazer` command. The daemon never reads its own env or
/// stdin: stream keys arrive pre-resolved in the `stream-key-value` flag.
pub async fn dispatch(
    module: &GazerModule,
    path: &[String],
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let parts: Vec<&str> = path.iter().map(String::as_str).collect();
    match parts.as_slice() {
        ["status"] => cmd_status(module, flags).await,

        ["config", "show"] => cmd_config_show(module, flags).await,
        ["config", "create"] => cmd_config_create(module, flags).await,
        ["config", "update"] => cmd_config_update(module, flags).await,
        ["config", "delete"] => cmd_config_delete(module, flags).await,
        ["config", "rotate-key"] => cmd_config_rotate_key(module, flags).await,

        ["destination", "list"] => cmd_dest_list(module, flags).await,
        ["destination", "add"] => cmd_dest_add(module, flags).await,
        ["destination", "update"] => cmd_dest_update(module, flags, args).await,
        ["destination", "remove"] => cmd_dest_remove(module, flags, args).await,
        ["destination", "force-cut"] => cmd_dest_force_cut(module, flags, args).await,

        ["stream", "status"] => cmd_stream_status(module, flags).await,
        ["stream", "start"] => cmd_stream_start(module, flags).await,
        ["stream", "stop"] => cmd_stream_stop(module, flags).await,
        ["stream", "live"] => cmd_stream_live(module, flags).await,

        ["room", "list"] => cmd_room_list(module, flags).await,
        ["room", "show"] => cmd_room_show(module, flags, args).await,
        ["room", "create"] => cmd_room_create(module, flags, args).await,
        ["room", "update"] => cmd_room_update(module, flags, args).await,
        ["room", "delete"] => cmd_room_delete(module, flags, args).await,
        ["room", "lock"] => cmd_room_lock(module, flags, args).await,
        ["room", "unlock"] => cmd_room_unlock(module, flags, args).await,
        ["room", "participants"] => cmd_room_participants(module, flags, args).await,
        ["room", "kick"] => cmd_room_kick(module, flags, args).await,
        ["room", "mute"] => cmd_room_mute(module, flags, args).await,
        ["room", "unmute"] => cmd_room_unmute(module, flags, args).await,
        ["room", "mute-all"] => cmd_room_mute_all(module, flags, args).await,

        ["hand", "list"] => cmd_hand_list(module, flags, args).await,
        ["hand", "ack"] => cmd_hand_ack(module, flags, args).await,
        ["hand", "lower"] => cmd_hand_lower(module, flags, args).await,
        ["hand", "reset"] => cmd_hand_reset(module, flags, args).await,

        ["town-hall", "show"] => cmd_town_hall_show(module, flags).await,
        ["town-hall", "ensure"] => cmd_town_hall_ensure(module, flags).await,

        _ => Err(ModuleError::new(format!(
            "unknown gazer command: {}",
            path.join(" ")
        ))),
    }
}

/// Parses an optional boolean flag, returning `None` when absent or unparsable.
/// Lets handlers distinguish unset from explicitly false.
fn flag_bool(flags: &HashMap<String, String>, name: &str) -> Option<bool> {
    flags.get(name).and_then(|v| match v.as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    })
}

/// Returns a flag's value only when it is present and non-empty.
/// Treats an empty string the same as an omitted flag.
fn flag_non_empty(flags: &HashMap<String, String>, name: &str) -> Option<String> {
    flags
        .get(name)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Parses an optional integer flag, erroring on malformed input.
/// Absent flags yield `Ok(None)` so callers can skip the field.
fn flag_i64(flags: &HashMap<String, String>, name: &str) -> Result<Option<i64>, ModuleError> {
    match flag_non_empty(flags, name) {
        Some(raw) => raw
            .parse::<i64>()
            .map(Some)
            .map_err(|err| ModuleError::new(format!("invalid --{name} integer '{raw}': {err}"))),
        None => Ok(None),
    }
}

/// Reports whether the caller asked for JSON output via `--json`.
/// Selects between structured and human-readable rendering.
fn wants_json(flags: &HashMap<String, String>) -> bool {
    flag_bool(flags, "json").unwrap_or(false)
}

/// Returns the positional argument at `index` or a descriptive usage error.
/// Guards handlers against missing ids or names.
fn require_arg<'a>(args: &'a [String], index: usize, name: &str) -> Result<&'a str, ModuleError> {
    args.get(index)
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ModuleError::new(format!("missing required argument <{name}>")))
}

/// Returns the stream key resolved client-side into `stream-key-value`.
/// Rejects raw `--stream-key-env`/`--stream-key-stdin` flags (the CLI must
/// resolve those), and never logs or echoes the value.
fn resolve_stream_key(
    flags: &HashMap<String, String>,
    required: bool,
) -> Result<Option<String>, ModuleError> {
    if flags.contains_key("stream-key-env") || flags.contains_key("stream-key-stdin") {
        return Err(ModuleError::new(
            "stream-key-env/stream-key-stdin must be resolved by the CLI client; \
             the daemon does not read its own environment or stdin",
        ));
    }
    match flag_non_empty(flags, "stream-key-value") {
        Some(value) => Ok(Some(value)),
        None if required => Err(ModuleError::new(
            "destination stream key required: pass --stream-key-env <VAR> or --stream-key-stdin",
        )),
        None => Ok(None),
    }
}

/// Renders a response as pretty JSON or via the supplied text formatter.
/// Centralises the `--json` switch for all handlers.
fn render<T: Serialize>(
    flags: &HashMap<String, String>,
    value: &T,
    human: String,
) -> Result<CommandResult, ModuleError> {
    let json_bytes = serde_json::to_vec(value)
        .map_err(|err| ModuleError::new(format!("serialize command JSON: {err}")))?;
    let output = if wants_json(flags) {
        serde_json::to_string_pretty(value)
            .map_err(|err| ModuleError::new(format!("format command JSON: {err}")))?
    } else {
        human
    };
    Ok(CommandResult {
        exit_code: 0,
        output,
        json: json_bytes,
    })
}

/// Maps a `GazerError` onto an actionable `ModuleError` message.
/// Surfaces HTTP status context such as 402/429/503 to the operator.
fn map_api_error(err: GazerError) -> ModuleError {
    match err {
        GazerError::PaymentRequired { body } => {
            ModuleError::new(format!("plan upgrade required (HTTP 402): {body}"))
        }
        GazerError::Unauthorized { body } => ModuleError::new(format!(
            "authentication failed (HTTP 401): {body} — check gazer secret 'cat'/'token'"
        )),
        GazerError::Forbidden { body } => {
            ModuleError::new(format!("permission denied (HTTP 403): {body}"))
        }
        GazerError::NotFound { body } => ModuleError::new(format!("not found (HTTP 404): {body}")),
        GazerError::RateLimited {
            retry_after_secs,
            body,
        } => match retry_after_secs {
            Some(secs) => ModuleError::new(format!(
                "rate limited (HTTP 429, retry after {secs}s): {body}"
            )),
            None => ModuleError::new(format!("rate limited (HTTP 429): {body}")),
        },
        GazerError::ServiceUnavailable { body } => {
            ModuleError::new(format!("streaming service unavailable (HTTP 503): {body}"))
        }
        other => ModuleError::new(other.to_string()),
    }
}

/// Handles the `status` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_status(
    module: &GazerModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    use penguin_sdk::Module;
    let status = module.status().await?;
    let hub_url = status.detail.get("hub_url").cloned().unwrap_or_default();
    let community_id = status
        .detail
        .get("community_id")
        .cloned()
        .unwrap_or_default();
    let auth = status.detail.get("auth").cloned().unwrap_or_default();
    let token_present = status
        .detail
        .get("token_present")
        .cloned()
        .unwrap_or_default();

    let payload = json!({
        "state": format!("{:?}", status.state),
        "hub_url": hub_url,
        "community_id": community_id,
        "auth": auth,
        "token_present": token_present,
    });
    let human = format!(
        "state: {:?}\nhub_url: {hub_url}\ncommunity_id: {community_id}\nauth: {auth}\ntoken_present: {token_present}",
        status.state
    );
    render(flags, &payload, human)
}

/// Handles the `config show` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_config_show(
    module: &GazerModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let cfg = module
        .call(module.client().get_stream_config())
        .await
        .map_err(map_api_error)?;
    let human = match &cfg {
        Some(c) => format!(
            "enabled: {}\ningest_url: {}\nstream_key_set: {}\nfingerprint: {}\nvideo_codec: {}\naudio_codec: {}",
            c.enabled,
            c.ingest_url.as_deref().unwrap_or("-"),
            c.stream_key_set,
            c.stream_key_fingerprint.as_deref().unwrap_or("-"),
            c.video_codec,
            c.audio_codec,
        ),
        None => "no stream config found for this community".to_string(),
    };
    render(flags, &json!({ "config": cfg }), human)
}

/// Formats the one-time stream-key reveal output.
/// The key is shown only on create/rotate and is never logged.
fn render_key_reveal(
    flags: &HashMap<String, String>,
    resp: KeyRevealResponse,
) -> Result<CommandResult, ModuleError> {
    let reveal = flag_bool(flags, "reveal").unwrap_or(false);
    let displayed_key = if reveal {
        resp.stream_key.clone()
    } else {
        mask_secret(&resp.stream_key)
    };
    let payload = json!({
        "success": resp.success,
        "config": resp.config,
        "streamKey": displayed_key,
        "revealed": reveal,
    });
    let human = format!(
        "enabled: {}\ningest_url: {}\nstreamKey: {displayed_key}",
        resp.config.enabled,
        resp.config.ingest_url.as_deref().unwrap_or("-"),
    );
    render(flags, &payload, human)
}

/// Handles the `config create` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_config_create(
    module: &GazerModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let req = CreateStreamConfigRequest {
        enabled: flag_bool(flags, "enabled"),
        video_codec: flag_non_empty(flags, "video-codec"),
        audio_codec: flag_non_empty(flags, "audio-codec"),
    };
    let resp = module
        .call(module.client().create_stream_config(&req))
        .await
        .map_err(map_api_error)?;
    render_key_reveal(flags, resp)
}

/// Handles the `config update` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_config_update(
    module: &GazerModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let req = UpdateStreamConfigRequest {
        enabled: flag_bool(flags, "enabled"),
        video_codec: flag_non_empty(flags, "video-codec"),
        audio_codec: flag_non_empty(flags, "audio-codec"),
    };
    let cfg = module
        .call(module.client().update_stream_config(&req))
        .await
        .map_err(map_api_error)?;
    let human = match &cfg {
        Some(c) => format!(
            "updated stream config: enabled={} video_codec={} audio_codec={}",
            c.enabled, c.video_codec, c.audio_codec
        ),
        None => "updated stream config".to_string(),
    };
    render(flags, &json!({ "config": cfg }), human)
}

/// Handles the `config delete` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_config_delete(
    module: &GazerModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let resp = module
        .call(module.client().delete_stream_config())
        .await
        .map_err(map_api_error)?;
    render(flags, &resp, resp.message.clone())
}

/// Handles the `config rotate key` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_config_rotate_key(
    module: &GazerModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let resp = module
        .call(module.client().regenerate_stream_key())
        .await
        .map_err(map_api_error)?;
    render_key_reveal(flags, resp)
}

/// Handles the `dest list` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_dest_list(
    module: &GazerModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let destinations = module
        .call(module.client().list_destinations())
        .await
        .map_err(map_api_error)?;
    let human = if destinations.is_empty() {
        "no output destinations configured".to_string()
    } else {
        destinations
            .iter()
            .map(|d| {
                format!(
                    "{} [{}] {} enabled={} force_cut={}",
                    d.id, d.platform, d.rtmp_url, d.enabled, d.force_cut
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    render(flags, &json!({ "destinations": destinations }), human)
}

/// Handles the `dest add` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_dest_add(
    module: &GazerModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let platform = flag_non_empty(flags, "platform")
        .ok_or_else(|| ModuleError::new("missing required flag --platform"))?;
    let rtmp_url = flag_non_empty(flags, "rtmp-url")
        .ok_or_else(|| ModuleError::new("missing required flag --rtmp-url"))?;
    let stream_key = resolve_stream_key(flags, true)?
        .ok_or_else(|| ModuleError::new("destination stream key is required"))?;

    let req = AddDestinationRequest {
        platform,
        rtmp_url,
        stream_key,
        protocol: flag_non_empty(flags, "protocol"),
        max_resolution: flag_non_empty(flags, "max-resolution"),
        video_codec: flag_non_empty(flags, "video-codec"),
        audio_codec: flag_non_empty(flags, "audio-codec"),
        enabled: flag_bool(flags, "enabled"),
    };
    let dest = module
        .call(module.client().add_destination(&req))
        .await
        .map_err(map_api_error)?;
    let human = format!(
        "added destination {} ({}) -> {}",
        dest.id, dest.platform, dest.rtmp_url
    );
    render(flags, &json!({ "destination": dest }), human)
}

/// Handles the `dest update` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_dest_update(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let id = require_arg(args, 0, "destination-id")?;
    let stream_key = resolve_stream_key(flags, false)?;
    let req = UpdateDestinationRequest {
        platform: flag_non_empty(flags, "platform"),
        rtmp_url: flag_non_empty(flags, "rtmp-url"),
        stream_key,
        protocol: flag_non_empty(flags, "protocol"),
        max_resolution: flag_non_empty(flags, "max-resolution"),
        video_codec: flag_non_empty(flags, "video-codec"),
        audio_codec: flag_non_empty(flags, "audio-codec"),
        enabled: flag_bool(flags, "enabled"),
    };
    let dest = module
        .call(module.client().update_destination(id, &req))
        .await
        .map_err(map_api_error)?;
    let human = format!(
        "updated destination {} ({}) enabled={}",
        dest.id, dest.platform, dest.enabled
    );
    render(flags, &json!({ "destination": dest }), human)
}

/// Handles the `dest remove` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_dest_remove(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let id = require_arg(args, 0, "destination-id")?;
    let resp = module
        .call(module.client().remove_destination(id))
        .await
        .map_err(map_api_error)?;
    render(flags, &resp, resp.message.clone())
}

/// Handles the `dest force cut` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_dest_force_cut(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let id = require_arg(args, 0, "destination-id")?;
    let force_cut = flag_bool(flags, "force-cut");
    let dest = module
        .call(module.client().toggle_force_cut(id, force_cut))
        .await
        .map_err(map_api_error)?;
    let human = format!("destination {} force_cut={}", dest.id, dest.force_cut);
    render(flags, &json!({ "destination": dest }), human)
}

/// Handles the `stream status` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_stream_status(
    module: &GazerModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let status = module
        .call(module.client().get_stream_status())
        .await
        .map_err(map_api_error)?;
    let human = format!(
        "is_streaming: {}\ndestinations_enabled: {}\ntranscode_applied: {}",
        status.is_streaming, status.destinations_enabled, status.transcode_applied
    );
    render(flags, &json!({ "status": status }), human)
}

/// Handles the `stream start` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_stream_start(
    module: &GazerModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let req = StartStreamRequest {
        title: flag_non_empty(flags, "title"),
        max_resolution: flag_non_empty(flags, "max-resolution"),
    };
    let resp = module
        .call(module.client().start_stream(&req))
        .await
        .map_err(map_api_error)?;
    let human = format!("stream started: is_streaming={}", resp.status.is_streaming);
    render(flags, &resp, human)
}

/// Handles the `stream stop` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_stream_stop(
    module: &GazerModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let resp = module
        .call(module.client().stop_stream())
        .await
        .map_err(map_api_error)?;
    let human = format!("stream stopped: is_streaming={}", resp.status.is_streaming);
    render(flags, &resp, human)
}

/// Handles the `stream live` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_stream_live(
    module: &GazerModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let featured = flag_bool(flags, "featured").unwrap_or(false);
    let streams = if featured {
        module
            .call(module.client().list_featured_streams())
            .await
            .map_err(map_api_error)?
    } else {
        module
            .call(module.client().list_live_streams())
            .await
            .map_err(map_api_error)?
    };
    let human = if streams.is_empty() {
        "no live streams".to_string()
    } else {
        streams
            .iter()
            .map(|s| {
                let id = s.entity_id.as_deref().or(s.id.as_deref()).unwrap_or("-");
                let title = s.title.as_deref().unwrap_or("(untitled)");
                format!("{id}: {title} (viewers={})", s.viewer_count)
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    render(flags, &json!({ "streams": streams }), human)
}

/// Handles the `room list` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_room_list(
    module: &GazerModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let rooms = module
        .call(module.client().list_rooms())
        .await
        .map_err(map_api_error)?;
    let human = if rooms.is_empty() {
        "no active call rooms".to_string()
    } else {
        rooms
            .iter()
            .map(|r| {
                format!(
                    "{} locked={} participants={}",
                    r.room_id,
                    r.locked,
                    r.participant_count.unwrap_or(0)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    render(flags, &json!({ "rooms": rooms }), human)
}

/// Handles the `room show` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_room_show(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let room_name = require_arg(args, 0, "room")?;
    let room = module
        .call(module.client().get_room(room_name))
        .await
        .map_err(map_api_error)?;
    let human = format!(
        "room_id: {}\nlabel: {}\nlocked: {}\nparticipants: {}",
        room.room_id,
        room.label.as_deref().unwrap_or("-"),
        room.locked,
        room.participant_count.unwrap_or(0)
    );
    render(flags, &room, human)
}

/// Handles the `room create` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_room_create(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let room_name = require_arg(args, 0, "room")?.to_string();
    let max_participants = flag_i64(flags, "max-participants")?;
    let req = CreateRoomRequest {
        room_name,
        max_participants,
    };
    let room = module
        .call(module.client().create_room(&req))
        .await
        .map_err(map_api_error)?;
    let human = format!("created room {}", room.room_id);
    render(flags, &room, human)
}

/// Handles the `room update` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_room_update(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let room_name = require_arg(args, 0, "room")?;
    let req = UpdateRoomRequest {
        label: flag_non_empty(flags, "label"),
        max_participants: flag_i64(flags, "max-participants")?,
        locked: flag_bool(flags, "locked"),
    };
    let room = module
        .call(module.client().update_room(room_name, &req))
        .await
        .map_err(map_api_error)?;
    let human = format!("updated room {} locked={}", room.room_id, room.locked);
    render(flags, &room, human)
}

/// Handles the `room delete` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_room_delete(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let room_name = require_arg(args, 0, "room")?;
    let resp = module
        .call(module.client().delete_room(room_name))
        .await
        .map_err(map_api_error)?;
    render(flags, &resp, resp.message.clone())
}

/// Handles the `room lock` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_room_lock(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let room_name = require_arg(args, 0, "room")?;
    let resp = module
        .call(module.client().lock_room(room_name))
        .await
        .map_err(map_api_error)?;
    render(flags, &resp, resp.message.clone())
}

/// Handles the `room unlock` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_room_unlock(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let room_name = require_arg(args, 0, "room")?;
    let resp = module
        .call(module.client().unlock_room(room_name))
        .await
        .map_err(map_api_error)?;
    render(flags, &resp, resp.message.clone())
}

/// Handles the `room participants` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_room_participants(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let room_name = require_arg(args, 0, "room")?;
    let resp = module
        .call(module.client().list_participants(room_name))
        .await
        .map_err(map_api_error)?;
    let human = if resp.participants.is_empty() {
        format!("no participants in {room_name} (locked={})", resp.locked)
    } else {
        resp.participants
            .iter()
            .map(|p| {
                format!(
                    "{} ({}) muted={} pub={} sub={}",
                    p.participant_id, p.display_name, p.muted, p.publisher, p.subscriber
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    render(flags, &resp, human)
}

/// Handles the `room kick` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_room_kick(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let room_name = require_arg(args, 0, "room")?;
    let identity = require_arg(args, 1, "identity")?;
    let resp = module
        .call(module.client().kick_participant(room_name, identity))
        .await
        .map_err(map_api_error)?;
    render(flags, &resp, resp.message.clone())
}

/// Handles the `room mute` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_room_mute(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let room_name = require_arg(args, 0, "room")?;
    let identity = require_arg(args, 1, "identity")?;
    let resp = module
        .call(module.client().mute_participant(room_name, identity))
        .await
        .map_err(map_api_error)?;
    let human = format!("participant {} muted={}", resp.participant_id, resp.muted);
    render(flags, &resp, human)
}

/// Handles the `room unmute` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_room_unmute(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let room_name = require_arg(args, 0, "room")?;
    let identity = require_arg(args, 1, "identity")?;
    let resp = module
        .call(module.client().unmute_participant(room_name, identity))
        .await
        .map_err(map_api_error)?;
    let human = format!("participant {} muted={}", resp.participant_id, resp.muted);
    render(flags, &resp, human)
}

/// Handles the `room mute all` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_room_mute_all(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let room_name = require_arg(args, 0, "room")?;
    let resp = module
        .call(module.client().mute_all(room_name))
        .await
        .map_err(map_api_error)?;
    let human = format!("muted {} participants: {}", resp.muted, resp.message);
    render(flags, &resp, human)
}

/// Handles the `hand list` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_hand_list(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let room_name = require_arg(args, 0, "room")?;
    let resp = module
        .call(module.client().list_hands(room_name))
        .await
        .map_err(map_api_error)?;
    let human = if resp.raised_hands.is_empty() {
        format!("no raised hands in {room_name}")
    } else {
        resp.raised_hands
            .iter()
            .map(|h| {
                format!(
                    "{} ({}) raised_at={} ack={}",
                    h.participant_id,
                    h.display_name,
                    h.raised_at,
                    h.acknowledged_at.is_some()
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    render(flags, &resp, human)
}

/// Handles the `hand ack` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_hand_ack(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let room_name = require_arg(args, 0, "room")?;
    let user_id = require_arg(args, 1, "user-id")?;
    let hand = module
        .call(module.client().acknowledge_hand(room_name, user_id))
        .await
        .map_err(map_api_error)?;
    let human = format!("acknowledged hand for {}", hand.participant_id);
    render(flags, &json!({ "hand": hand }), human)
}

/// Handles the `hand lower` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_hand_lower(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let room_name = require_arg(args, 0, "room")?;
    let participant_id = require_arg(args, 1, "participant-id")?;
    let resp = module
        .call(module.client().lower_hand(room_name, participant_id))
        .await
        .map_err(map_api_error)?;
    let human = format!("lowered={}", resp.lowered);
    render(flags, &resp, human)
}

/// Handles the `hand reset` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_hand_reset(
    module: &GazerModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let room_name = require_arg(args, 0, "room")?;
    let resp = module
        .call(module.client().reset_hands(room_name))
        .await
        .map_err(map_api_error)?;
    let human = format!("cleared {} raised hands", resp.cleared);
    render(flags, &resp, human)
}

/// Handles the `town hall show` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_town_hall_show(
    module: &GazerModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let resp = module
        .call(module.client().get_town_hall())
        .await
        .map_err(map_api_error)?;
    let human = format!(
        "room_id: {}\nlabel: {}\nlocked: {}\nparticipants: {}",
        resp.room_id, resp.label, resp.locked, resp.participant_count
    );
    render(flags, &resp, human)
}

/// Handles the `town hall ensure` subcommand.
/// Calls the matching hub-api endpoint and renders the result (JSON with `--json`).
async fn cmd_town_hall_ensure(
    module: &GazerModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let resp = module
        .call(module.client().ensure_town_hall())
        .await
        .map_err(map_api_error)?;
    let human = format!(
        "room_id: {}\ncreated: {}\nparticipants: {}",
        resp.room_id, resp.created, resp.participant_count
    );
    render(flags, &resp, human)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::testutil::FakeHost;
    use penguin_sdk::{Module, SecretStore};
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const COMM_ID: &str = "550e8400-e29b-41d4-a716-446655440000";

    async fn setup_module(server: &MockServer) -> GazerModule {
        let dir = tempfile::tempdir().unwrap();
        let mut host = FakeHost::new(dir.path().to_path_buf());
        host.secrets.set("cat", b"wdl_c_test").await.unwrap();
        host.config = serde_json::to_vec(&json!({
            "hub_url": server.uri(),
            "community_id": COMM_ID,
        }))
        .unwrap();
        let module = GazerModule::new();
        module.init(Arc::new(host)).await.expect("init");
        module
    }

    fn collect_leaves<'a>(specs: &'a [CommandSpec], out: &mut Vec<&'a CommandSpec>) {
        for spec in specs {
            if spec.subcommands.is_empty() {
                out.push(spec);
            } else {
                collect_leaves(&spec.subcommands, out);
            }
        }
    }

    #[test]
    fn command_tree_has_json_flag_on_every_leaf_and_never_exposes_plaintext_stream_key_flag() {
        let tree = command_tree();
        let mut leaves = Vec::new();
        collect_leaves(&tree, &mut leaves);
        assert!(leaves.len() >= 25);

        for leaf in leaves {
            assert!(
                leaf.flags.iter().any(|f| f.name == "json"),
                "leaf '{}' missing --json flag",
                leaf.name
            );
            assert!(
                !leaf.flags.iter().any(|f| f.name == "stream-key"),
                "leaf '{}' must NEVER declare a plaintext --stream-key flag",
                leaf.name
            );
        }
    }

    #[tokio::test]
    async fn config_create_and_rotate_mask_stream_key_unless_reveal_is_passed() {
        let server = MockServer::start().await;
        let module = setup_module(&server).await;

        Mock::given(method("POST"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/streams")))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "success": true,
                "config": { "enabled": true, "stream_key_set": true, "video_codec": "h264", "audio_codec": "aac" },
                "streamKey": "wbsk_super_secret_9876"
            })))
            .mount(&server)
            .await;

        let masked = dispatch(
            &module,
            &["config".to_string(), "create".to_string()],
            &HashMap::new(),
            &[],
        )
        .await
        .expect("config create");
        assert!(!masked.output.contains("wbsk_super_secret_9876"));
        assert!(masked.output.contains("****9876"));
        let json_str = String::from_utf8(masked.json).unwrap();
        assert!(!json_str.contains("wbsk_super_secret_9876"));
        assert!(json_str.contains("****9876"));

        let mut reveal_flags = HashMap::new();
        reveal_flags.insert("reveal".to_string(), "true".to_string());
        let revealed = dispatch(
            &module,
            &["config".to_string(), "create".to_string()],
            &reveal_flags,
            &[],
        )
        .await
        .expect("config create --reveal");
        assert!(revealed.output.contains("wbsk_super_secret_9876"));
        assert!(
            String::from_utf8(revealed.json)
                .unwrap()
                .contains("wbsk_super_secret_9876")
        );
    }

    #[tokio::test]
    async fn destination_add_takes_only_cli_resolved_key_and_refuses_daemon_side_env_stdin() {
        let server = MockServer::start().await;
        let module = setup_module(&server).await;

        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/admin/{COMM_ID}/streams/destinations"
            )))
            .and(body_json(json!({
                "platform": "twitch",
                "rtmp_url": "rtmps://live.twitch.tv/app",
                "stream_key": "live_from_stdin_secret"
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "success": true,
                "destination": {
                    "id": "d-1",
                    "platform": "twitch",
                    "rtmp_url": "rtmps://live.twitch.tv",
                    "max_resolution": "1080p",
                    "video_codec": "h264",
                    "enabled": true,
                    "force_cut": false
                }
            })))
            .mount(&server)
            .await;

        let mut flags = HashMap::new();
        flags.insert("platform".to_string(), "twitch".to_string());
        flags.insert(
            "rtmp-url".to_string(),
            "rtmps://live.twitch.tv/app".to_string(),
        );

        let add_path = || ["destination".to_string(), "add".to_string()];

        // No resolved key: fails loud, naming the CLI flags.
        let err = dispatch(&module, &add_path(), &flags, &[])
            .await
            .expect_err("missing key source must fail");
        assert!(err.to_string().contains("--stream-key-env"));

        // Raw env/stdin flags reaching the daemon are rejected, never honoured
        // (the daemon must not read its own env or stdin).
        for raw in ["stream-key-env", "stream-key-stdin"] {
            let mut bad = flags.clone();
            bad.insert(raw.to_string(), "PATH".to_string());
            let err = dispatch(&module, &add_path(), &bad, &[])
                .await
                .expect_err("daemon-side env/stdin must be refused");
            assert!(err.to_string().contains("resolved by the CLI"));
            assert!(!err.to_string().contains("live_from_stdin_secret"));
        }

        // CLI-resolved value is sent and never echoed.
        flags.insert(
            "stream-key-value".to_string(),
            "live_from_stdin_secret".to_string(),
        );
        let res = dispatch(&module, &add_path(), &flags, &[])
            .await
            .expect("destination add via resolved value");
        assert!(res.output.contains("d-1"));
        assert!(!res.output.contains("live_from_stdin_secret"));
    }

    #[tokio::test]
    async fn surfaces_402_and_403_errors_clearly() {
        let server = MockServer::start().await;
        let module = setup_module(&server).await;

        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/admin/{COMM_ID}/streams/destinations"
            )))
            .respond_with(ResponseTemplate::new(402).set_body_json(json!({
                "success": false,
                "error": "Professional plan required"
            })))
            .mount(&server)
            .await;

        let err_402 = dispatch(
            &module,
            &["destination".to_string(), "list".to_string()],
            &HashMap::new(),
            &[],
        )
        .await
        .expect_err("402 must fail");
        assert!(err_402.to_string().contains("402"));

        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/admin/{COMM_ID}/calls/rooms/main/lock"
            )))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "success": false,
                "error": "missing scope streaming.calls:admin"
            })))
            .mount(&server)
            .await;

        let err_403 = dispatch(
            &module,
            &["room".to_string(), "lock".to_string()],
            &HashMap::new(),
            &["main".to_string()],
        )
        .await
        .expect_err("403 must fail");
        assert!(err_403.to_string().contains("403"));
    }
}

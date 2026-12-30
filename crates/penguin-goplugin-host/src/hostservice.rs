//! The host's `HostService` gRPC server: one instance per launched plugin,
//! answering from that module's own [`HostServices`] and nothing else.
//!
//! Which module a call is for is decided by which connection it arrived on
//! (each launch has its own socket and pinned client certificate), never by
//! anything the plugin says about itself.

use std::sync::Arc;

use tonic::service::Routes;
use tonic::{Request, Response, Status};

use penguin_proto::sdk::v1 as pb;
use penguin_proto::sdk::v1::host_service_server::{HostService, HostServiceServer};
use penguin_sdk::convert::event_from_proto;
use penguin_sdk::{HostServices, LogLevel, SecretError};

/// Builds the routes that serve `host` to the plugin loaded as `module`.
pub fn routes(module: impl Into<String>, host: Arc<dyn HostServices>) -> Routes {
    let service = ModuleHostService {
        module: module.into(),
        host,
    };
    Routes::new(HostServiceServer::new(service))
}

struct ModuleHostService {
    module: String,
    host: Arc<dyn HostServices>,
}

/// The wire form of a secret error. `"not found"` is the sentinel plugins map
/// back to [`SecretError::NotFound`].
fn secret_error(err: SecretError) -> String {
    match err {
        SecretError::NotFound => "not found".to_string(),
        other => other.to_string(),
    }
}

#[tonic::async_trait]
impl HostService for ModuleHostService {
    async fn log(
        &self,
        request: Request<pb::LogRequest>,
    ) -> Result<Response<pb::LogResponse>, Status> {
        let request = request.into_inner();
        let level = LogLevel::parse(&request.level).unwrap_or_default();
        let fields: Vec<(&str, &str)> = request
            .fields
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        self.host.logger().log(level, &request.message, &fields);
        Ok(Response::new(pb::LogResponse {}))
    }

    async fn secrets_get(
        &self,
        request: Request<pb::SecretsGetRequest>,
    ) -> Result<Response<pb::SecretsGetResponse>, Status> {
        let key = request.into_inner().key;
        let (value, error) = match self.host.secrets().get(&key).await {
            Ok(value) => (value, String::new()),
            Err(err) => (Vec::new(), secret_error(err)),
        };
        Ok(Response::new(pb::SecretsGetResponse { value, error }))
    }

    async fn secrets_set(
        &self,
        request: Request<pb::SecretsSetRequest>,
    ) -> Result<Response<pb::SecretsSetResponse>, Status> {
        let request = request.into_inner();
        let result = self.host.secrets().set(&request.key, &request.value).await;
        let error = result.err().map(secret_error).unwrap_or_default();
        Ok(Response::new(pb::SecretsSetResponse { error }))
    }

    async fn secrets_delete(
        &self,
        request: Request<pb::SecretsDeleteRequest>,
    ) -> Result<Response<pb::SecretsDeleteResponse>, Status> {
        let key = request.into_inner().key;
        let result = self.host.secrets().delete(&key).await;
        let error = result.err().map(secret_error).unwrap_or_default();
        Ok(Response::new(pb::SecretsDeleteResponse { error }))
    }

    async fn license_feature_enabled(
        &self,
        request: Request<pb::LicenseFeatureEnabledRequest>,
    ) -> Result<Response<pb::LicenseFeatureEnabledResponse>, Status> {
        let enabled = self
            .host
            .license()
            .feature_enabled(&request.into_inner().key);
        Ok(Response::new(pb::LicenseFeatureEnabledResponse { enabled }))
    }

    async fn license_tier(
        &self,
        _request: Request<pb::LicenseTierRequest>,
    ) -> Result<Response<pb::LicenseTierResponse>, Status> {
        Ok(Response::new(pb::LicenseTierResponse {
            tier: self.host.license().tier(),
        }))
    }

    async fn data_dir(
        &self,
        _request: Request<pb::DataDirRequest>,
    ) -> Result<Response<pb::DataDirResponse>, Status> {
        let path = self
            .host
            .data_dir()
            .into_os_string()
            .into_string()
            .map_err(|_| Status::internal("data directory path is not UTF-8"))?;
        Ok(Response::new(pb::DataDirResponse { path }))
    }

    async fn config(
        &self,
        _request: Request<pb::ConfigRequest>,
    ) -> Result<Response<pb::ConfigResponse>, Status> {
        Ok(Response::new(pb::ConfigResponse {
            config: self.host.config(),
        }))
    }

    async fn publish_event(
        &self,
        request: Request<pb::PublishEventRequest>,
    ) -> Result<Response<pb::PublishEventResponse>, Status> {
        let mut event = event_from_proto(&request.into_inner());
        // A plugin cannot publish as another module.
        event.module.clone_from(&self.module);
        self.host.events().publish(event);
        Ok(Response::new(pb::PublishEventResponse {}))
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex;

    use async_trait::async_trait;
    use penguin_sdk::{Event, EventSink, LicenseChecker, Logger, Metrics, SecretStore};

    use super::*;

    #[derive(Default)]
    struct Sink(Mutex<Vec<String>>);
    impl EventSink for Sink {
        fn publish(&self, event: Event) {
            self.0.lock().unwrap().push(event.module);
        }
    }

    struct Failing;
    #[async_trait]
    impl SecretStore for Failing {
        async fn get(&self, key: &str) -> Result<Vec<u8>, SecretError> {
            match key {
                "absent" => Err(SecretError::NotFound),
                _ => Err(SecretError::Other("keychain locked".to_string())),
            }
        }
        async fn set(&self, _key: &str, _value: &[u8]) -> Result<(), SecretError> {
            Err(SecretError::Other("keychain locked".to_string()))
        }
        async fn delete(&self, _key: &str) -> Result<(), SecretError> {
            Err(SecretError::NotFound)
        }
    }

    struct Host(Arc<Sink>);
    impl HostServices for Host {
        fn logger(&self) -> Arc<dyn Logger> {
            unreachable!("not logged here")
        }
        fn secrets(&self) -> Arc<dyn SecretStore> {
            Arc::new(Failing)
        }
        fn license(&self) -> Arc<dyn LicenseChecker> {
            unreachable!("no license calls here")
        }
        fn metrics(&self) -> Arc<dyn Metrics> {
            unreachable!("metrics have no RPC")
        }
        fn config(&self) -> Vec<u8> {
            Vec::new()
        }
        fn data_dir(&self) -> PathBuf {
            PathBuf::new()
        }
        fn events(&self) -> Arc<dyn EventSink> {
            self.0.clone()
        }
    }

    fn service(sink: &Arc<Sink>) -> ModuleHostService {
        ModuleHostService {
            module: "mine".to_string(),
            host: Arc::new(Host(Arc::clone(sink))),
        }
    }

    #[tokio::test]
    async fn an_event_is_published_as_the_loaded_module_whatever_it_claims() {
        let sink = Arc::new(Sink::default());
        let request = pb::PublishEventRequest {
            module: "somebody-else".to_string(),
            ..Default::default()
        };
        service(&sink)
            .publish_event(Request::new(request))
            .await
            .unwrap();
        assert_eq!(*sink.0.lock().unwrap(), ["mine"]);
    }

    #[tokio::test]
    async fn secret_errors_reach_the_plugin_and_only_absence_reads_as_not_found() {
        let service = service(&Arc::new(Sink::default()));
        let get = |key: &str| {
            Request::new(pb::SecretsGetRequest {
                key: key.to_string(),
                ..Default::default()
            })
        };
        let absent = service.secrets_get(get("absent")).await.unwrap();
        assert_eq!(absent.into_inner().error, "not found");
        let locked = service.secrets_get(get("other")).await.unwrap();
        assert!(locked.into_inner().error.contains("keychain locked"));
        let set = service
            .secrets_set(Request::new(pb::SecretsSetRequest::default()))
            .await
            .unwrap();
        assert!(set.into_inner().error.contains("keychain locked"));
    }
}

//! The `service` property of a profile, and what each MongoDB environment
//! is known by.

use std::str::FromStr;

use serde::Deserialize;
use serde::de::IntoDeserializer;

use super::property::{UnknownVariant, from_str_by_name};
use crate::base_url::BaseUrl;
use crate::https_url::Issuer;
use crate::secrets::DeviceFlowClientId;

/// The device-flow client of the Atlas CLI in commercial Atlas.
const CLOUD_CLIENT_ID: &str = "0oabtxactgS3gHIR0297";
/// The device-flow client of the Atlas CLI in Atlas for Government.
const CLOUD_GOV_CLIENT_ID: &str = "0oabtyfelbTBdoucy297";

/// The Atlas environment a profile talks to: commercial Atlas or Atlas for
/// Government.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Service {
    #[default]
    Cloud,
    CloudGov,
}

from_str_by_name!(Service);

/// The device-flow client that is registered for a MongoDB environment, by
/// its base URL. The same table as the Go Atlas CLI has.
pub(super) fn device_flow_client_id_of(base_url: &BaseUrl) -> Option<DeviceFlowClientId> {
    let client_id = match base_url.as_str() {
        "https://localhost:8080"
        | "http://cloud-local.mmscloudteam.com"
        | "https://cloud-dev.mongodb.com"
        | "https://cloud-qa.mongodb.com" => "0oadn4hoajpzxeSEy357",
        "https://cloud-internal.mongodb.com" => "0oayl6fukpaL0ilPP297",
        "https://cloud-dev.mongodbgov.com" => "0oafm2iv10KRawp5U357",
        "https://cloud-stage.mongodb.com" | "https://cloud.mongodb.com" => CLOUD_CLIENT_ID,
        "https://cloud.mongodbgov.com" => CLOUD_GOV_CLIENT_ID,
        _ => return None,
    };
    Some(DeviceFlowClientId::new(client_id).expect("the literal is not empty"))
}

impl Service {
    /// The default base URL for this service environment.
    pub fn default_base_url(&self) -> BaseUrl {
        let base_url = match self {
            Service::Cloud => "https://cloud.mongodb.com",
            Service::CloudGov => "https://cloud.mongodbgov.com",
        };
        BaseUrl::new(base_url).expect("the literal is an absolute https URL")
    }

    /// The well-known OAuth2 client ID for the Atlas CLI device flow.
    ///
    /// This is the public client ID registered with MongoDB's identity
    /// provider specifically for the Atlas CLI. It is not a secret.
    pub fn cli_client_id(&self) -> DeviceFlowClientId {
        let client_id = match self {
            Service::Cloud => CLOUD_CLIENT_ID,
            Service::CloudGov => CLOUD_GOV_CLIENT_ID,
        };
        DeviceFlowClientId::new(client_id).expect("the literal is not empty")
    }

    /// The Authorization Server that issues `user_account` tokens for this
    /// service environment.
    pub fn default_auth_server_issuer(&self) -> Issuer {
        let issuer = match self {
            Service::Cloud => "https://authorize.mongodb.com",
            Service::CloudGov => "https://authorize.mongodbgov.com",
        };
        Issuer::new(issuer).expect("the literal is an https URL without query or fragment")
    }
}

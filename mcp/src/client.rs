use std::time::Duration;

use anyhow::{Result, anyhow};
use reqwest::blocking::Client;
use flarepass_core::sync::{
    AuthSessionResponse, InitVaultRequest, LoginRequest, PutItemRequest, PutItemResponse,
    SyncPullResponse, VaultMetaPublic,
};

pub struct WorkerClient {
    base_url: String,
    token: Option<String>,
    http: Client,
}

impl WorkerClient {
    pub fn new(base_url: impl Into<String>, token: Option<String>) -> Self {
        let http = Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token,
            http,
        }
    }

    fn net_err(&self, e: reqwest::Error) -> anyhow::Error {
        if e.is_connect() || e.is_timeout() {
            anyhow!("Can't reach {}. Check your connection and the server address.", self.base_url)
        } else {
            e.into()
        }
    }

    pub fn get_meta(&self) -> Result<VaultMetaPublic> {
        let res = self
            .http
            .get(format!("{}/api/meta", self.base_url))
            .send().map_err(|e| self.net_err(e))?;
        if !res.status().is_success() {
            return Err(anyhow!("GET /api/meta failed: {} {}", res.status(), res.text().unwrap_or_default()));
        }
        Ok(res.json()?)
    }

    pub fn init_vault(&self, req: &InitVaultRequest) -> Result<AuthSessionResponse> {
        let res = self
            .http
            .post(format!("{}/api/init", self.base_url))
            .json(req)
            .send().map_err(|e| self.net_err(e))?;
        if !res.status().is_success() {
            return Err(anyhow!("POST /api/init failed: {} {}", res.status(), res.text().unwrap_or_default()));
        }
        Ok(res.json()?)
    }

    pub fn login(&self, req: &LoginRequest) -> Result<AuthSessionResponse> {
        let res = self
            .http
            .post(format!("{}/api/login", self.base_url))
            .json(req)
            .send().map_err(|e| self.net_err(e))?;
        if !res.status().is_success() {
            return Err(anyhow!("POST /api/login failed: {} {}", res.status(), res.text().unwrap_or_default()));
        }
        Ok(res.json()?)
    }

    pub fn sync_pull(&self, since: u64) -> Result<SyncPullResponse> {
        let token = self.token.as_deref().ok_or_else(|| anyhow!("Missing bearer token"))?;
        let res = self
            .http
            .get(format!("{}/api/sync?since={since}", self.base_url))
            .bearer_auth(token)
            .send().map_err(|e| self.net_err(e))?;
        if !res.status().is_success() {
            return Err(anyhow!("GET /api/sync failed: {} {}", res.status(), res.text().unwrap_or_default()));
        }
        Ok(res.json()?)
    }

    pub fn put_item(&self, id: &str, req: &PutItemRequest) -> Result<PutItemResponse> {
        flarepass_core::crypto::validate_uuid(id)?;
        let token = self.token.as_deref().ok_or_else(|| anyhow!("Missing bearer token"))?;
        let res = self
            .http
            .put(format!("{}/api/items/{id}", self.base_url))
            .bearer_auth(token)
            .json(req)
            .send().map_err(|e| self.net_err(e))?;
        if !res.status().is_success() {
            return Err(anyhow!("PUT /api/items/{id} failed: {} {}", res.status(), res.text().unwrap_or_default()));
        }
        Ok(res.json()?)
    }

    pub fn backup_raw(&self) -> Result<String> {
        let token = self.token.as_deref().ok_or_else(|| anyhow!("Missing bearer token"))?;
        let res = self
            .http
            .get(format!("{}/api/backup", self.base_url))
            .bearer_auth(token)
            .send().map_err(|e| self.net_err(e))?;
        if !res.status().is_success() {
            return Err(anyhow!("GET /api/backup failed: {} {}", res.status(), res.text().unwrap_or_default()));
        }
        Ok(res.text()?)
    }

    pub fn logout(&self) -> Result<()> {
        if let Some(token) = self.token.as_deref() {
            let _ = self
                .http
                .post(format!("{}/api/logout", self.base_url))
                .bearer_auth(token)
                .send();
        }
        Ok(())
    }
}

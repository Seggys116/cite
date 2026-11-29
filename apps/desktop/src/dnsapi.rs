use std::sync::Arc;

use cite_client::ClientError;
use cite_client::dns::{ApplyReport, Change, DnsClient, Record, Verified, Zone};

use crate::demo_dns::DemoDns;

pub type Res<T> = Result<T, ClientError>;

// the real client, or the in-memory one the demo runs on
#[derive(Clone)]
pub enum DnsHandle {
    Live(DnsClient),
    Demo(Arc<DemoDns>),
}

impl DnsHandle {
    pub async fn verify(&self) -> Res<Verified> {
        match self {
            Self::Live(c) => c.verify().await,
            Self::Demo(d) => d.verify(),
        }
    }

    pub async fn list_zones(&self) -> Res<Vec<Zone>> {
        match self {
            Self::Live(c) => c.list_zones().await,
            Self::Demo(d) => d.list_zones(),
        }
    }

    pub async fn list_records(&self, zone: &Zone) -> Res<Vec<Record>> {
        match self {
            Self::Live(c) => c.list_records(zone).await,
            Self::Demo(d) => d.list_records(zone),
        }
    }

    pub async fn apply(&self, zone: &Zone, changes: &[Change]) -> Res<ApplyReport> {
        match self {
            Self::Live(c) => c.apply(zone, changes).await,
            Self::Demo(d) => d.apply(zone, changes),
        }
    }
}

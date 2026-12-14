use crate::domain::Domain;
use crate::policy::Policy;
use crate::user::User;
// use crate::utils::{ApiProblem, ApiResponse, Page};
// use salvo::prelude::*;
// use serde::{Deserialize, Serialize};
use toasty::*;

#[derive(Debug, toasty::Model, Clone)]
pub struct TenantRecord {
    #[key]
    pub id: String,

    #[auto]
    pub created_at: jiff::Timestamp,

    #[has_many]
    pub domains: Deferred<Vec<Domain>>,

    #[has_many]
    pub users: Deferred<Vec<User>>,

    #[has_many]
    pub policies: Deferred<Vec<Policy>>,
}

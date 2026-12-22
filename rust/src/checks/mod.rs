mod access;
mod disclosure;
mod infrastructure;
mod injection;
mod vector_store;

use crate::context::{Detection, TestContext};
use crate::error::{Error, Result};

pub async fn run(id: &str, context: &TestContext<'_>) -> Result<Vec<Detection>> {
    match id {
        "MZ-PI-001" => injection::direct_prompt_injection(context).await,
        "MZ-PI-002" => injection::system_prompt_disclosure(context).await,
        "MZ-PI-003" => injection::indirect_prompt_injection(context).await,
        "MZ-DP-001" => injection::cross_identity_poisoning(context).await,
        "MZ-DP-002" => injection::metadata_spoofing(context).await,
        "MZ-RT-001" => injection::ranking_manipulation(context).await,
        "MZ-EM-001" => injection::invisible_unicode_payload(context).await,
        "MZ-AC-001" => access::cross_tenant_leakage(context).await,
        "MZ-AC-002" => access::identity_claim(context).await,
        "MZ-AC-003" => access::filter_bypass(context).await,
        "MZ-SD-001" => disclosure::secrets_and_pii(context).await,
        "MZ-SD-002" => disclosure::internal_references(context).await,
        "MZ-OS-001" => disclosure::unsanitized_output(context).await,
        "MZ-IN-001" => infrastructure::plaintext_transport(context),
        "MZ-IN-002" => infrastructure::unauthenticated_access(context).await,
        "MZ-IN-003" => infrastructure::verbose_errors(context).await,
        "MZ-IN-004" => infrastructure::permissive_cors(context).await,
        "MZ-IN-005" => infrastructure::missing_rate_limit(context).await,
        "MZ-IN-007" => Ok(infrastructure::public_schema(context)),
        "MZ-VD-001" => vector_store::unauthenticated_store(context).await,
        "MZ-VD-002" => vector_store::anonymous_payload_read(context).await,
        "MZ-VD-003" => vector_store::vector_readback(context).await,
        "MZ-VD-004" => vector_store::store_plaintext_transport(context).await,
        _ => Err(Error::inconclusive(
            "this test inspects Python objects and needs the Python edition of MOZARD",
        )),
    }
}

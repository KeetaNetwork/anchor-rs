//! What an asset-movement operation reports when the anchor answers with a
//! failure, over a canned transport.

use std::error::Error;
use std::sync::Arc;

use async_trait::async_trait;
use keetanetwork_account::{GenericAccount, KeyED25519};
use keetanetwork_anchor::testing::create_account_from_seed;
use keetanetwork_anchor_client::{
	AnchorClientError, AnchorContext, AnchorHttpTransport, AssetMovementBlocker, AssetMovementClient,
	AssetMovementProviderInfo, EndpointAuth, HttpResponse, KeetaClient, ListTransactionsRequest, OperationEndpoint,
	Resolver, RetryAfter, TransferStatus, TransportError,
};
use serde_json::json;

type TestResult = Result<(), Box<dyn Error>>;

/// An anchor that answers every request with the same response.
#[derive(Debug)]
struct FixedAnchor(HttpResponse);

#[async_trait]
impl AnchorHttpTransport for FixedAnchor {
	async fn get(&self, _url: &str) -> Result<HttpResponse, TransportError> {
		Ok(self.0.clone())
	}

	async fn post(&self, _url: &str, _body: &[u8]) -> Result<HttpResponse, TransportError> {
		Ok(self.0.clone())
	}
}

/// An asset-movement client whose anchor always answers with `response`.
fn client(response: HttpResponse) -> AssetMovementClient {
	let transport = Arc::new(FixedAnchor(response));
	let signer = GenericAccount::Ed25519(create_account_from_seed::<KeyED25519>(0));
	let roots: [GenericAccount; 0] = [];
	let resolver = Resolver::new(KeetaClient::new("http://node.test"), transport.clone(), roots);

	AssetMovementClient::new(AnchorContext::new(resolver, transport, signer))
}

/// A provider advertising the operations under test.
fn provider_info() -> AssetMovementProviderInfo {
	let operations = ["getTransferStatus", "listTransactions"]
		.into_iter()
		.map(|name| {
			let url = format!("https://anchor.test/{name}");
			(name.to_string(), OperationEndpoint { url, auth: EndpointAuth::Required })
		})
		.collect();

	AssetMovementProviderInfo {
		id: "provider".to_string(),
		operations,
		supported_assets: Vec::new(),
		location_metadata: None,
		legal: None,
		account: None,
	}
}

/// Read a transfer status that the anchor answers with `response`.
async fn transfer_status(response: HttpResponse) -> Result<TransferStatus, AnchorClientError> {
	client(response)
		.provider(provider_info())
		.transfer_status("1")
		.await
}

#[tokio::test]
async fn a_missing_transfer_reports_its_status() {
	let missing = transfer_status(HttpResponse::new(404, "{}")).await;
	assert!(matches!(missing, Err(AnchorClientError::Service { status: 404 })), "got {missing:?}");
}

#[tokio::test]
async fn a_retry_hint_does_not_hide_the_status() {
	let hinted = HttpResponse::new(503, "{}").with_retry_after(Some(RetryAfter::Seconds(2)));
	let unavailable = transfer_status(hinted).await;
	assert!(matches!(unavailable, Err(AnchorClientError::Service { status: 503 })), "got {unavailable:?}");
}

#[tokio::test]
async fn a_retry_hint_does_not_hide_a_blocker() {
	let body = json!({
		"ok": false,
		"name": "KeetaAssetMovementAnchorAdditionalKYCNeededError",
		"code": "KEETA_ANCHOR_ASSET_MOVEMENT_ADDITIONAL_KYC_NEEDED",
		"error": "additional KYC needed",
		"data": { "toCompleteFlow": null }
	});
	let hinted = HttpResponse::new(403, body.to_string()).with_retry_after(Some(RetryAfter::Seconds(2)));
	let blocked = transfer_status(hinted).await;
	assert!(
		matches!(
			blocked,
			Err(AnchorClientError::Blocker { blocker: AssetMovementBlocker::AdditionalKycNeeded { .. } })
		),
		"got {blocked:?}"
	);
}

#[tokio::test]
async fn a_failed_post_reports_its_status() {
	let client = client(HttpResponse::new(404, "{}"));
	let provider = client.provider(provider_info());
	let missing = provider
		.list_transactions(&ListTransactionsRequest::default())
		.await;
	assert!(matches!(missing, Err(AnchorClientError::Service { status: 404 })), "got {missing:?}");
}

#[tokio::test]
async fn a_success_with_a_retry_hint_is_decoded() -> TestResult {
	let body = json!({ "ok": true, "transactions": [], "total": "0" });
	let hinted = HttpResponse::new(200, body.to_string()).with_retry_after(Some(RetryAfter::Seconds(2)));
	let client = client(hinted);
	let page = client
		.provider(provider_info())
		.list_transactions(&ListTransactionsRequest::default())
		.await?;
	assert!(page.transactions.is_empty());
	Ok(())
}

#[tokio::test]
async fn a_pending_answer_without_a_result_is_not_a_success() {
	let hint = Some(RetryAfter::Seconds(2));
	let pending = [
		HttpResponse::new(202, "{}"),
		HttpResponse::new(200, r#"{"retryAfter":500}"#),
		HttpResponse::new(200, "{}").with_retry_after(hint),
	];
	for response in pending {
		let client = client(response);
		let provider = client.provider(provider_info());
		let page = provider
			.list_transactions(&ListTransactionsRequest::default())
			.await;
		assert!(matches!(page, Err(AnchorClientError::Body { .. })), "got {page:?}");
	}
}

//! The asset-movement anchor client: discover providers and run every
//! operation over the shared service layer.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::ops::Deref;

use keetanetwork_anchor::signing::Signable;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use super::error::{AccountStatus, AssetMovementBlocker};
use super::metadata::{
	AssetMovementProviderInfo, AssetMovementQuery, Disclaimer, EndpointAuth, ProviderFilter, ProviderSearch,
};
use super::request::{
	id_literal, literal, CreatePersistentForwardingAddressRequest, CreatePersistentForwardingTemplateRequest,
	ExecuteTransferRequest, InitiatePersistentForwardingTemplateRequest, ListForwardingAddressTemplatesRequest,
	ListForwardingAddressesRequest, ListTransactionsRequest, ShareKycRequest, TransferRequest,
};
use super::response::{
	AddressPage, ForwardingAddress, ForwardingTemplate, ShareKycOutcome, SimulatedTransfer, TemplatePage,
	TemplateSession, TransactionPage, Transfer, TransferStatus,
};
use crate::error::AnchorClientError;
use crate::service::{pending_delay, AnchorContext, AnchorOutcome, Auth, BodyEnvelope, Call, Endpoint, Method};

/// The transport request fields, keyed by name.
type Fields = Map<String, Value>;

/// How to pace and bound a polled operation (e.g. awaiting a share-KYC
/// promise).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwaitOptions {
	/// The minimum delay between polls, in milliseconds. The provider's
	/// `retryAfter` hint overrides this when it is longer.
	pub interval_ms: u32,
	/// The overall deadline, in milliseconds, after which the poll gives up.
	pub timeout_ms: u32,
}

impl Default for AwaitOptions {
	fn default() -> Self {
		Self { interval_ms: 2_000, timeout_ms: 300_000 }
	}
}

/// An asset-movement anchor client over a shared [`AnchorContext`].
///
/// Discovery returns [`AssetMovementProvider`] handles carrying the resolved
/// metadata; every operation lives on the handle, mirroring the reference
/// `KeetaAssetMovementAnchorProvider`. A stored
/// [`AssetMovementProviderInfo`] snapshot rebinds through
/// [`provider`](Self::provider).
pub struct AssetMovementClient {
	context: AnchorContext,
}

impl AssetMovementClient {
	/// A client discovering and signing through `context`.
	pub fn new(context: AnchorContext) -> Self {
		Self { context }
	}

	/// Every asset-movement provider across all roots.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError`] when no metadata root can be read.
	pub async fn providers(&self) -> Result<Vec<AssetMovementProvider<'_>>, AnchorClientError> {
		let providers = self.lookup(ProviderFilter::default()).await?;
		Ok(self.handles(providers))
	}

	/// Every provider whose published `supportedAssets` satisfies `search`
	/// (asset, endpoints, and rails).
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError`] when no metadata root can be read.
	pub async fn providers_for_transfer(
		&self,
		search: &ProviderSearch,
	) -> Result<Vec<AssetMovementProvider<'_>>, AnchorClientError> {
		let mut providers = self.lookup(ProviderFilter::default()).await?;
		providers.retain(|info| search.accepts(info));

		Ok(self.handles(providers))
	}

	/// The provider with `id`, when one advertises asset movement.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError`] when no metadata root can be read.
	pub async fn provider_by_id(
		&self,
		id: impl Into<String>,
	) -> Result<Option<AssetMovementProvider<'_>>, AnchorClientError> {
		let providers = self.lookup(ProviderFilter::by_id(id)).await?;
		Ok(providers.into_iter().next().map(|info| self.provider(info)))
	}

	/// The provider whose entry was signed by `account`, when present.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError`] when no metadata root can be read.
	pub async fn provider_by_account(
		&self,
		account: impl Into<String>,
	) -> Result<Option<AssetMovementProvider<'_>>, AnchorClientError> {
		let providers = self.lookup(ProviderFilter::by_account(account)).await?;
		Ok(providers.into_iter().next().map(|info| self.provider(info)))
	}

	/// The legal disclaimers of the provider with `id`, or [`None`] when no
	/// such provider exists or it publishes none (the reference
	/// `getProviderLegalDisclaimersByID`).
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError`] when no metadata root can be read.
	pub async fn provider_legal_disclaimers_by_id(
		&self,
		id: impl Into<String>,
	) -> Result<Option<Vec<Disclaimer>>, AnchorClientError> {
		let provider = self.provider_by_id(id).await?;
		let disclaimers = provider.and_then(|provider| provider.legal_disclaimers());

		Ok(disclaimers)
	}

	/// Bind a stored [`AssetMovementProviderInfo`] snapshot back to this
	/// client, yielding the operation-carrying handle. This is the stateless
	/// per-call primitive FFI layers rebind through.
	pub fn provider(&self, info: AssetMovementProviderInfo) -> AssetMovementProvider<'_> {
		AssetMovementProvider { client: self, info }
	}

	/// The signer's account string.
	fn account(&self) -> &str {
		self.context.caller().account()
	}

	/// Bind each discovered snapshot to this client.
	fn handles(&self, infos: Vec<AssetMovementProviderInfo>) -> Vec<AssetMovementProvider<'_>> {
		infos.into_iter().map(|info| self.provider(info)).collect()
	}

	/// Discover provider snapshots matching `filter`.
	async fn lookup(&self, filter: ProviderFilter) -> Result<Vec<AssetMovementProviderInfo>, AnchorClientError> {
		let providers = self
			.context
			.resolver()
			.lookup::<AssetMovementQuery>(&filter)
			.await?;

		Ok(providers)
	}

	/// Fill, sign, and send a `POST`, injecting the signer's account into the
	/// body and decoding the ready response into `T`.
	async fn post<T: DeserializeOwned>(
		&self,
		endpoint: &Endpoint,
		auth_meta: EndpointAuth,
		params: &[(&str, &str)],
		mut fields: Fields,
		signed: &[Signable<'_>],
	) -> Result<T, AnchorClientError> {
		fields.insert("account".into(), Value::String(self.account().to_string()));
		let call = Call {
			endpoint,
			params,
			method: Method::Post,
			auth: post_auth(auth_meta),
			signed,
			envelope: BodyEnvelope::Flat,
			body: Some(Value::Object(fields)),
		};
		let outcome = self.context.caller().invoke(call).await?;
		expect_ready(outcome)
	}

	/// Fill, sign, and send a `GET`, decoding the ready response into `T`.
	async fn get<T: DeserializeOwned>(
		&self,
		endpoint: &Endpoint,
		auth_meta: EndpointAuth,
		params: &[(&str, &str)],
		signed: &[Signable<'_>],
	) -> Result<T, AnchorClientError> {
		let auth = match auth_meta.signs() {
			true => Auth::SignedUrl,
			false => Auth::None,
		};

		let method = Method::Get;
		let envelope = BodyEnvelope::Flat;
		let call = Call { endpoint, params, method, auth, signed, envelope, body: None };
		let outcome = self.context.caller().invoke(call).await?;

		expect_ready(outcome)
	}

	/// Poll `url` until the anchor reports the pending share complete, pausing
	/// with `sleep` between polls and giving up once the summed delay exceeds
	/// `options.timeout_ms`.
	///
	/// The promise contract is status-only (a settled `200` may carry any
	/// body), so the poll reads the raw response instead of decoding it. Only
	/// a `202` is pending; a failure status ends the poll.
	async fn poll_promise<S, Fut>(
		&self,
		url: &str,
		options: AwaitOptions,
		sleep: S,
	) -> Result<ShareKycOutcome, AnchorClientError>
	where
		S: Fn(u32) -> Fut,
		Fut: Future<Output = ()>,
	{
		let endpoint = Endpoint::from(url);
		let signed: [Signable<'_>; 0] = [];
		let mut elapsed_ms: u32 = 0;

		loop {
			let call = Call {
				endpoint: &endpoint,
				params: &[],
				method: Method::Get,
				auth: Auth::None,
				signed: &signed,
				envelope: BodyEnvelope::Flat,
				body: None,
			};

			let response = self.context.caller().send(call).await?;
			let Some(after_ms) = pending_delay(response)? else {
				return Ok(ShareKycOutcome { is_pending: false, promise_url: None });
			};

			let wait = after_ms.max(options.interval_ms).max(1);
			if elapsed_ms.saturating_add(wait) > options.timeout_ms {
				return Err(AnchorClientError::Timeout { operation: "shareKYC", timeout_ms: options.timeout_ms });
			}

			sleep(wait).await;
			elapsed_ms = elapsed_ms.saturating_add(wait);
		}
	}
}

/// A discovered provider bound to its client, the reference
/// `KeetaAssetMovementAnchorProvider`: every operation lives here, and the
/// resolved metadata snapshot is reachable through [`Deref`] and
/// [`info`](Self::info).
///
/// The handle holds nothing live so it is freely cloned and cheaply rebound from
/// a stored snapshot via [`AssetMovementClient::provider`].
#[derive(Clone)]
pub struct AssetMovementProvider<'c> {
	client: &'c AssetMovementClient,
	info: AssetMovementProviderInfo,
}

impl Deref for AssetMovementProvider<'_> {
	type Target = AssetMovementProviderInfo;

	fn deref(&self) -> &Self::Target {
		&self.info
	}
}

impl AssetMovementProvider<'_> {
	/// The resolved metadata snapshot.
	pub fn info(&self) -> &AssetMovementProviderInfo {
		&self.info
	}

	/// Unwrap the handle into its metadata snapshot, e.g. for storage or for
	/// crossing an FFI boundary.
	pub fn into_info(self) -> AssetMovementProviderInfo {
		self.info
	}

	/// Whether the provider advertises `operation`.
	pub fn is_operation_supported(&self, operation: impl AsRef<str>) -> bool {
		self.info.operations.contains(operation)
	}

	/// Simulate a transfer, returning the instruction choices without committing.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError::UnsupportedOperation`] when the provider
	/// does not advertise `simulateTransfer`, or any request failure.
	pub async fn simulate_transfer(&self, request: &TransferRequest) -> Result<SimulatedTransfer, AnchorClientError> {
		let (endpoint, auth) = self.operation("simulateTransfer")?;
		let signed = request.signable()?;
		self.client
			.post(&endpoint, auth, &[], request.transport_fields(), &signed)
			.await
	}

	/// Initiate a transfer. The request's recipient is required.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError::UnsupportedOperation`] when the provider
	/// does not advertise `initiateTransfer`, [`AnchorClientError::Body`] when
	/// the recipient is missing, or any request failure.
	pub async fn initiate_transfer(&self, request: &TransferRequest) -> Result<Transfer, AnchorClientError> {
		if request.to.recipient.is_none() {
			return Err(AnchorClientError::Body { reason: "initiateTransfer requires a recipient".to_string() });
		}

		let (endpoint, auth) = self.operation("initiateTransfer")?;
		let signed = request.signable()?;
		self.client
			.post(&endpoint, auth, &[], request.transport_fields(), &signed)
			.await
	}

	/// Execute a pull instruction for a transfer.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError::UnsupportedOperation`] when the provider
	/// does not advertise `executeTransfer`, or any request failure.
	pub async fn execute_transfer(
		&self,
		request: &ExecuteTransferRequest,
	) -> Result<TransferStatus, AnchorClientError> {
		let (endpoint, auth) = self.operation("executeTransfer")?;
		let signed = request.signable()?;
		let params = [("id", request.id.as_str())];
		self.client
			.post(&endpoint, auth, &params, request.transport_fields(), &signed)
			.await
	}

	/// Read the status of transfer `id` (signed URL).
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError::UnsupportedOperation`] when the provider
	/// does not advertise `getTransferStatus`, or any request failure.
	pub async fn transfer_status(&self, id: impl AsRef<str>) -> Result<TransferStatus, AnchorClientError> {
		let id = id.as_ref();
		let (endpoint, auth) = self.operation("getTransferStatus")?;
		let signed = id_literal("get-transaction", id);
		let params = [("id", id)];
		self.client.get(&endpoint, auth, &params, &signed).await
	}

	/// Read whether the signer's account is ready to use this provider.
	///
	/// Resolves the transport `actionRequired` discriminant into [`AccountStatus`],
	/// folding a recognized asset-movement blocker returned as an error into
	/// [`AccountStatus::ActionRequired`]. A request-level failure still errors.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError::UnsupportedOperation`] when the provider
	/// does not advertise `getAccountStatus`, [`AnchorClientError::Service`]
	/// when the anchor returns an unrecognized error, or any request failure.
	pub async fn account_status(&self) -> Result<AccountStatus, AnchorClientError> {
		let (endpoint, auth) = self.operation("getAccountStatus")?;
		let signed = literal(&["get-account-status"]);
		let mut fields = Fields::new();
		fields.insert("account".into(), Value::String(self.client.account().to_string()));
		let auth = post_auth(auth);
		let call = Call {
			endpoint: &endpoint,
			params: &[],
			method: Method::Post,
			auth,
			signed: &signed,
			envelope: BodyEnvelope::Flat,
			body: Some(Value::Object(fields)),
		};

		let response = self.client.context.caller().send(call).await?;
		let body: Value = serde_json::from_slice(&response.body)
			.map_err(|error| AnchorClientError::Body { reason: error.to_string() })?;
		resolve_account_status(&body, response.status)
	}

	/// Deactivate a persistent-forwarding template by id.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError::UnsupportedOperation`] when the provider
	/// does not advertise `deactivatePersistentForwardingTemplate`, or any
	/// request failure.
	pub async fn deactivate_persistent_forwarding_template(
		&self,
		id: impl AsRef<str>,
	) -> Result<(), AnchorClientError> {
		self.deactivate(
			"deactivatePersistentForwardingTemplate",
			"deactivate-persistent-forwarding-template",
			id.as_ref(),
		)
		.await
	}

	/// Deactivate a persistent-forwarding address by id.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError::UnsupportedOperation`] when the provider
	/// does not advertise `deactivatePersistentForwarding`, or any request
	/// failure.
	pub async fn deactivate_persistent_forwarding_address(&self, id: impl AsRef<str>) -> Result<(), AnchorClientError> {
		self.deactivate("deactivatePersistentForwarding", "deactivate-persistent-forwarding-address", id.as_ref())
			.await
	}

	/// Open a persistent-forwarding template session.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError::UnsupportedOperation`] when the provider
	/// does not advertise `initiatePersistentForwardingTemplate`, or any
	/// request failure.
	pub async fn initiate_persistent_forwarding_template(
		&self,
		request: &InitiatePersistentForwardingTemplateRequest,
	) -> Result<TemplateSession, AnchorClientError> {
		let (endpoint, auth) = self.operation("initiatePersistentForwardingTemplate")?;
		let signed = request.signable()?;
		let fields = request.transport_fields();

		self.client
			.post(&endpoint, auth, &[], fields, &signed)
			.await
	}

	/// Create a persistent-forwarding template.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError::UnsupportedOperation`] when the provider
	/// does not advertise `createPersistentForwardingTemplate`, or any request
	/// failure.
	pub async fn create_persistent_forwarding_template(
		&self,
		request: &CreatePersistentForwardingTemplateRequest,
	) -> Result<ForwardingTemplate, AnchorClientError> {
		let (endpoint, auth) = self.operation("createPersistentForwardingTemplate")?;
		let signed = request.signable()?;
		let fields = request.transport_fields();

		self.client
			.post(&endpoint, auth, &[], fields, &signed)
			.await
	}

	/// List persistent-forwarding templates.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError::UnsupportedOperation`] when the provider
	/// does not advertise `listPersistentForwardingTemplate`, or any request
	/// failure.
	pub async fn list_forwarding_address_templates(
		&self,
		request: &ListForwardingAddressTemplatesRequest,
	) -> Result<TemplatePage, AnchorClientError> {
		let (endpoint, auth) = self.operation("listPersistentForwardingTemplate")?;
		let signed = request.signable();
		let fields = request.transport_fields();

		self.client
			.post(&endpoint, auth, &[], fields, &signed)
			.await
	}

	/// Create a persistent-forwarding address, returning its (obfuscated)
	/// details.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError::UnsupportedOperation`] when the provider
	/// does not advertise `createPersistentForwarding`, or any request failure.
	pub async fn create_persistent_forwarding_address(
		&self,
		request: &CreatePersistentForwardingAddressRequest,
	) -> Result<ForwardingAddress, AnchorClientError> {
		let (endpoint, auth) = self.operation("createPersistentForwarding")?;
		let signed = request.signable()?;
		let fields = request.transport_fields();

		self.client
			.post(&endpoint, auth, &[], fields, &signed)
			.await
	}

	/// List persistent-forwarding addresses.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError::UnsupportedOperation`] when the provider
	/// does not advertise `listPersistentForwarding`, or any request failure.
	pub async fn list_forwarding_addresses(
		&self,
		request: &ListForwardingAddressesRequest,
	) -> Result<AddressPage, AnchorClientError> {
		let (endpoint, auth) = self.operation("listPersistentForwarding")?;
		let signed = request.signable();
		let fields = request.transport_fields();

		self.client
			.post(&endpoint, auth, &[], fields, &signed)
			.await
	}

	/// List asset-movement transactions.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError::UnsupportedOperation`] when the provider
	/// does not advertise `listTransactions`, or any request failure.
	pub async fn list_transactions(
		&self,
		request: &ListTransactionsRequest,
	) -> Result<TransactionPage, AnchorClientError> {
		let (endpoint, auth) = self.operation("listTransactions")?;
		let signed = request.signable();
		let fields = request.transport_fields();

		self.client
			.post(&endpoint, auth, &[], fields, &signed)
			.await
	}

	/// Share KYC attributes with the provider.
	///
	/// Returns the anchor's outcome; when [`ShareKycOutcome::is_pending`] is set
	/// the caller polls [`ShareKycOutcome::promise_url`] until it completes.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError::UnsupportedOperation`] when the provider
	/// does not advertise `shareKYC`, or any request failure.
	pub async fn share_kyc_attributes(&self, request: &ShareKycRequest) -> Result<ShareKycOutcome, AnchorClientError> {
		let (endpoint, auth) = self.operation("shareKYC")?;
		let signed = request.signable();
		self.client
			.post(&endpoint, auth, &[], request.transport_fields(), &signed)
			.await
	}

	/// Share KYC attributes and, when the anchor reports the share pending with
	/// a promise URL, poll that URL to completion.
	///
	/// `sleep` pauses between polls; `options` bounds the interval and overall
	/// deadline. Elapsed time is summed from the observed delays, so no wall
	/// clock is required.
	///
	/// # Errors
	///
	/// Returns [`AnchorClientError::UnsupportedOperation`] when the provider
	/// does not advertise `shareKYC`, [`AnchorClientError::Timeout`] when the
	/// promise does not resolve within `options.timeout_ms`, or any request
	/// failure.
	pub async fn share_kyc_attributes_and_wait<S, Fut>(
		&self,
		request: &ShareKycRequest,
		options: AwaitOptions,
		sleep: S,
	) -> Result<ShareKycOutcome, AnchorClientError>
	where
		S: Fn(u32) -> Fut,
		Fut: Future<Output = ()>,
	{
		let outcome = self.share_kyc_attributes(request).await?;
		let Some(promise_url) = outcome.promise_url.clone().filter(|_| outcome.is_pending) else {
			return Ok(outcome);
		};

		let url = self.resolve_promise_url(&promise_url)?;
		self.client.poll_promise(&url, options, sleep).await
	}

	/// The endpoint and authentication for an advertised operation, or a typed
	/// error naming the missing one.
	fn operation(&self, name: &'static str) -> Result<(Endpoint, EndpointAuth), AnchorClientError> {
		let endpoint = self
			.info
			.operations
			.get(name)
			.ok_or(AnchorClientError::UnsupportedOperation { operation: name })?;
		Ok((Endpoint::from(endpoint.url.as_str()), endpoint.auth))
	}

	/// Deactivate the resource `id` through the advertised `operation_name`,
	/// signing the `signed_name` literal, discarding the response body.
	async fn deactivate(
		&self,
		operation_name: &'static str,
		signed_name: &'static str,
		id: &str,
	) -> Result<(), AnchorClientError> {
		let (endpoint, auth) = self.operation(operation_name)?;
		let signed = id_literal(signed_name, id);
		let params = [("id", id)];
		let _: Value = self
			.client
			.post(&endpoint, auth, &params, Fields::new(), &signed)
			.await?;

		Ok(())
	}

	/// Resolve a (possibly relative) share-KYC promise URL against the
	/// provider's `shareKYC` endpoint.
	fn resolve_promise_url(&self, promise_url: &str) -> Result<String, AnchorClientError> {
		let (endpoint, _auth) = self.operation("shareKYC")?;
		let base = endpoint.url(&[])?;

		join_promise_url(base.as_str(), promise_url)
	}
}

/// Resolve a promise URL against the share-KYC endpoint `base`. An absolute
/// promise URL replaces the base; a root- or path-relative one is joined onto
/// it.
fn join_promise_url(base: &str, promise: &str) -> Result<String, AnchorClientError> {
	let base = url::Url::parse(base)?;
	let joined = base.join(promise)?;
	Ok(joined.to_string())
}

/// The `POST` auth mode for a metadata auth requirement.
fn post_auth(auth: EndpointAuth) -> Auth {
	match auth.signs() {
		true => Auth::SignedBody,
		false => Auth::None,
	}
}

/// The ready value, or a body error when the anchor asked to retry a
/// non-pollable operation.
fn expect_ready<T>(outcome: AnchorOutcome<T>) -> Result<T, AnchorClientError> {
	outcome
		.ready()
		.ok_or(AnchorClientError::Body { reason: "anchor asked to retry a non-pollable operation".to_string() })
}

/// Resolve a `getAccountStatus` body into an [`AccountStatus`].
fn resolve_account_status(body: &Value, status: u16) -> Result<AccountStatus, AnchorClientError> {
	if body.get("ok").and_then(Value::as_bool) == Some(false) {
		let blocker = AssetMovementBlocker::from_transport(body);
		return match blocker {
			AssetMovementBlocker::Other { .. } => Err(AnchorClientError::Service { status }),
			recognized => Ok(AccountStatus::ActionRequired { blockers: vec![recognized] }),
		};
	}

	let action_required = body
		.get("actionRequired")
		.and_then(Value::as_bool)
		.unwrap_or(false);
	if !action_required {
		return Ok(AccountStatus::Ready);
	}

	let blockers = body
		.get("errors")
		.and_then(Value::as_array)
		.map(|errors| {
			errors
				.iter()
				.map(AssetMovementBlocker::from_transport)
				.collect()
		})
		.unwrap_or_default();
	Ok(AccountStatus::ActionRequired { blockers })
}

#[cfg(test)]
mod tests {
	use alloc::boxed::Box;
	use alloc::sync::Arc;

	use async_trait::async_trait;
	use keetanetwork_account::{GenericAccount, KeyED25519};
	use keetanetwork_anchor::testing::create_account_from_seed;
	use keetanetwork_client::KeetaClient;
	use serde_json::json;

	use super::*;
	use crate::error::TransportError;
	use crate::resolver::Resolver;
	use crate::transport::{AnchorHttpTransport, HttpResponse, RetryAfter};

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

	/// Poll a promise that always answers with `response`.
	async fn poll(response: HttpResponse) -> Result<ShareKycOutcome, AnchorClientError> {
		let transport = Arc::new(FixedAnchor(response));
		let signer = GenericAccount::Ed25519(create_account_from_seed::<KeyED25519>(0));
		let roots: [GenericAccount; 0] = [];
		let resolver = Resolver::new(KeetaClient::new("http://node.test"), transport.clone(), roots);
		let client = AssetMovementClient::new(AnchorContext::new(resolver, transport, signer));

		client
			.poll_promise("https://anchor.test/_promises/1", AwaitOptions::default(), |_millis| async {})
			.await
	}

	#[tokio::test]
	async fn a_promise_is_pending_only_while_accepted() {
		let pending = poll(HttpResponse::new(202, "")).await;
		assert!(matches!(pending, Err(AnchorClientError::Timeout { .. })), "got {pending:?}");

		let missing = poll(HttpResponse::new(404, "{}")).await;
		assert!(matches!(missing, Err(AnchorClientError::Service { status: 404 })), "got {missing:?}");

		let hinted = HttpResponse::new(500, "{}").with_retry_after(Some(RetryAfter::Seconds(1)));
		let failed = poll(hinted).await;
		assert!(matches!(failed, Err(AnchorClientError::Service { status: 500 })), "got {failed:?}");
	}

	#[tokio::test]
	async fn a_rejected_promise_keeps_its_blocker() {
		let body = json!({
			"ok": false,
			"name": "KeetaAssetMovementAnchorAdditionalKYCNeededError",
			"code": "KEETA_ANCHOR_ASSET_MOVEMENT_ADDITIONAL_KYC_NEEDED",
			"error": "additional KYC needed",
			"data": { "toCompleteFlow": null }
		});
		let rejected = poll(HttpResponse::new(403, body.to_string())).await;
		assert!(
			matches!(
				rejected,
				Err(AnchorClientError::Blocker { blocker: AssetMovementBlocker::AdditionalKycNeeded { .. } })
			),
			"got {rejected:?}"
		);
	}

	#[test]
	fn a_ready_account_resolves_to_ready() -> Result<(), AnchorClientError> {
		let body = json!({ "ok": true, "actionRequired": false });
		assert_eq!(resolve_account_status(&body, 200)?, AccountStatus::Ready);
		Ok(())
	}

	#[test]
	fn a_blocked_account_collects_its_errors() -> Result<(), AnchorClientError> {
		let body = json!({
			"ok": true,
			"actionRequired": true,
			"errors": [{ "name": "n", "code": "KEETA_ANCHOR_ASSET_MOVEMENT_ADDITIONAL_KYC_NEEDED", "error": "e", "data": { "toCompleteFlow": null } }]
		});
		let status = resolve_account_status(&body, 200)?;
		assert!(matches!(status, AccountStatus::ActionRequired { blockers } if blockers.len() == 1));
		Ok(())
	}

	#[test]
	fn a_thrown_asset_movement_error_folds_into_action_required() -> Result<(), AnchorClientError> {
		let body = json!({
			"ok": false,
			"name": "KeetaAssetMovementAnchorKYCShareNeededError",
			"code": "KEETA_ANCHOR_ASSET_MOVEMENT_KYC_SHARE_NEEDED",
			"error": "share needed",
			"data": { "shareWithPrincipals": ["keeta_p"], "acceptedIssuers": [] }
		});
		let status = resolve_account_status(&body, 403)?;
		assert!(matches!(status, AccountStatus::ActionRequired { .. }));
		Ok(())
	}

	#[test]
	fn an_unrecognized_error_is_a_service_failure() {
		let body = json!({ "ok": false, "name": "Other", "code": "NOPE", "error": "boom" });
		assert!(matches!(resolve_account_status(&body, 500), Err(AnchorClientError::Service { status: 500 })));
	}

	#[test]
	fn a_root_relative_promise_url_resolves_against_the_share_endpoint() -> Result<(), AnchorClientError> {
		let resolved = join_promise_url("https://anchor.example/api/shareKYC", "/_promises/abc")?;
		assert_eq!(resolved, "https://anchor.example/_promises/abc");
		Ok(())
	}

	#[test]
	fn a_path_relative_promise_url_resolves_beside_the_endpoint() -> Result<(), AnchorClientError> {
		let resolved = join_promise_url("https://anchor.example/api/shareKYC", "status/42")?;
		assert_eq!(resolved, "https://anchor.example/api/status/42");
		Ok(())
	}

	#[test]
	fn an_absolute_promise_url_replaces_the_base() -> Result<(), AnchorClientError> {
		let resolved = join_promise_url("https://anchor.example/api/shareKYC", "https://other.example/p/1")?;
		assert_eq!(resolved, "https://other.example/p/1");
		Ok(())
	}
}

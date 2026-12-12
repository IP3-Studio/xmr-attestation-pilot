//! JSON-RPC 2.0 over plain HTTP POST to the sequencer on `127.0.0.1:P`
//! (jsonrpsee, positional parameters; `lez/sequencer/service/rpc/src/lib.rs`).
//!
//! Reply shapes (from the LEZ source, confirmed on a live throwaway
//! sequencer; fixtures in `tests/fixtures/rpc/`):
//!
//! | Method | Params | Result |
//! |---|---|---|
//! | `checkHealth` (:61) | `[]` | `null` |
//! | `getZoneId` (:158) | `[]` | 64 lowercase hex digits (`ZoneId`, serde `Hex`) |
//! | `getLastBlockId` (:79) | `[]` | a number |
//! | `getBlock` (:69) | `[id]` | base64 of the Borsh `Block`, or `null` |
//! | `getTransaction` (:85) | `["<hash hex>"]` | `["<base64 Borsh LeeTransaction>", block_id]` or `null` |
//! | `getTransactionReceipt` (:92) | `["<hash hex>"]` | `{"success":bool,"fee":{"gas_exec","gas_stor","fee_base","tip","refund"}}` or `null` |
//! | `getAccount` (:147) | `["<base58>"]` | `{"nonce":N,"data":{"actor_states":{"<program base58>":[bytes]}}}` or `null` |
//! | `getAccountView` (:106) | `[{"account_id","program_account_id"}]` | the account projected on that program (its state may be `[]`) or `null` |
//! | `getAccountBalance` (:82) | `["<base58>"]` | a number (`u128`) |
//! | `getAccountsNonces` (:98) | `[["<base58>", …]]` | an array of numbers (`u128`) |
//! | `getFeeState` (:57) | `[]` | `FeeStateQuote` (`service/protocol/src/lib.rs:35-58`) |
//!
//! `u128` values are parsed from the reply text with typed deserialization,
//! never through `serde_json::Value` (which would turn numbers above
//! `u64::MAX` into floats).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::sync::Mutex;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::wire::ids;

/// How a request failed below JSON-RPC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// Nothing answered (connection refused, timeout, reset).
    Unreachable(String),
    /// An HTTP status other than 200 without a JSON-RPC body.
    Http(u16),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Unreachable(why) => write!(f, "sequencer unreachable: {why}"),
            TransportError::Http(code) => write!(f, "HTTP status {code}"),
        }
    }
}

/// One JSON-RPC exchange: a request body in, the response body out.
pub trait Transport {
    fn post(&self, method: &str, body: &str) -> Result<String, TransportError>;
}

impl<T: Transport + ?Sized> Transport for &T {
    fn post(&self, method: &str, body: &str) -> Result<String, TransportError> {
        (**self).post(method, body)
    }
}

/// Plain HTTP to `http://127.0.0.1:<port>/`, and nowhere else: the RPC has no
/// caller authentication and stays on loopback (design 8.1). No proxy is
/// used (ureq 2 reads no proxy from the environment unless asked).
pub struct HttpTransport {
    url: String,
    agent: ureq::Agent,
}

impl HttpTransport {
    pub fn loopback(port: u16) -> HttpTransport {
        HttpTransport::loopback_with_timeout(port, Duration::from_secs(10))
    }

    pub fn loopback_with_timeout(port: u16, timeout: Duration) -> HttpTransport {
        let agent = ureq::AgentBuilder::new().timeout(timeout).redirects(0).build();
        HttpTransport { url: format!("http://127.0.0.1:{port}/"), agent }
    }

    pub fn url(&self) -> &str {
        &self.url
    }
}

impl Transport for HttpTransport {
    fn post(&self, _method: &str, body: &str) -> Result<String, TransportError> {
        match self.agent.post(&self.url).set("Content-Type", "application/json").send_string(body) {
            Ok(resp) => resp.into_string().map_err(|e| TransportError::Unreachable(e.to_string())),
            // jsonrpsee answers JSON-RPC errors with 200; another status may
            // still carry a JSON-RPC error body.
            Err(ureq::Error::Status(code, resp)) => match resp.into_string() {
                Ok(text) if text.trim_start().starts_with('{') => Ok(text),
                _ => Err(TransportError::Http(code)),
            },
            Err(ureq::Error::Transport(t)) => Err(TransportError::Unreachable(t.to_string())),
        }
    }
}

/// Why a call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RpcError {
    Transport(TransportError),
    /// The server's JSON-RPC error object.
    Rpc { code: i64, message: String },
    /// The reply is not the shape this method returns.
    BadReply { method: String, why: String },
}

impl RpcError {
    /// Nothing answered on the port (as opposed to a wrong answer).
    pub fn is_unreachable(&self) -> bool {
        matches!(self, RpcError::Transport(TransportError::Unreachable(_)))
    }
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RpcError::Transport(t) => write!(f, "{t}"),
            RpcError::Rpc { code, message } => write!(f, "JSON-RPC error {code}: {message}"),
            RpcError::BadReply { method, why } => write!(f, "{method}: unexpected reply ({why})"),
        }
    }
}

impl std::error::Error for RpcError {}

/// `getTransactionReceipt`'s `FeeReceipt` (`lez/common/src/block.rs:53-62`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct FeeReceipt {
    pub gas_exec: u64,
    pub gas_stor: u64,
    pub fee_base: u128,
    pub tip: u128,
    pub refund: u128,
}

/// `TransactionReceipt` (`lez/common/src/block.rs:64-72`): `success: false`
/// means the action reverted and its fee was still charged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub success: bool,
    pub fee: FeeReceipt,
}

/// `FeeStateQuote` (`lez/sequencer/service/protocol/src/lib.rs:35-58`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
pub struct FeeState {
    pub height: u64,
    pub base_fee_exec: u64,
    pub base_fee_stor: u64,
    pub next_base_fee_exec_floor: u64,
    pub next_base_fee_exec_ceiling: u64,
    pub next_base_fee_stor_floor: u64,
    pub next_base_fee_stor_ceiling: u64,
    pub max_gas_exec: u64,
    pub max_gas_stor: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountJson {
    nonce: u128,
    data: AccountDataJson,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountDataJson {
    actor_states: BTreeMap<String, Vec<u8>>,
}

/// An account as `getAccount` or `getAccountView` returns it: its nonce and
/// actor states by program id. `getAccountView` returns only the selected
/// program's entry, possibly empty (`lee/state_machine/core/src/account.rs:163-170`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountView {
    pub nonce: u128,
    pub actor_states: BTreeMap<[u8; 32], Vec<u8>>,
}

impl AccountView {
    /// The actor state under `program`; empty when there is none.
    pub fn state(&self, program: &[u8; 32]) -> &[u8] {
        self.actor_states.get(program).map(Vec::as_slice).unwrap_or(&[])
    }
}

#[derive(Deserialize)]
struct Envelope<R> {
    result: R,
}

/// The JSON-RPC client.
pub struct Rpc<T> {
    transport: T,
    next_id: Mutex<u64>,
}

impl Rpc<HttpTransport> {
    /// A client for the sequencer whose RPC listens on `127.0.0.1:port`.
    pub fn loopback(port: u16) -> Rpc<HttpTransport> {
        Rpc::new(HttpTransport::loopback(port))
    }
}

impl<T: Transport> Rpc<T> {
    pub fn new(transport: T) -> Rpc<T> {
        Rpc { transport, next_id: Mutex::new(1) }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// One call; returns the whole reply text after checking it is a
    /// JSON-RPC success (an object with `result`, without `error`).
    pub fn call_raw(&self, method: &str, params: Value) -> Result<String, RpcError> {
        let id = {
            let mut guard = self.next_id.lock().unwrap_or_else(|p| p.into_inner());
            let id = *guard;
            *guard = guard.wrapping_add(1);
            id
        };
        let body = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string();
        let text = self.transport.post(method, &body).map_err(RpcError::Transport)?;
        let value: Value = serde_json::from_str(&text)
            .map_err(|e| RpcError::BadReply { method: method.to_owned(), why: format!("not JSON: {e}") })?;
        let obj = value
            .as_object()
            .ok_or_else(|| RpcError::BadReply { method: method.to_owned(), why: "not an object".into() })?;
        if let Some(err) = obj.get("error") {
            let code = err.get("code").and_then(Value::as_i64).unwrap_or(0);
            let message = err.get("message").and_then(Value::as_str).unwrap_or("").to_owned();
            return Err(RpcError::Rpc { code, message });
        }
        if !obj.contains_key("result") {
            return Err(RpcError::BadReply { method: method.to_owned(), why: "no result".into() });
        }
        Ok(text)
    }

    /// One call with a typed result.
    pub fn call<R: DeserializeOwned>(&self, method: &str, params: Value) -> Result<R, RpcError> {
        let text = self.call_raw(method, params)?;
        serde_json::from_str::<Envelope<R>>(&text)
            .map(|e| e.result)
            .map_err(|e| RpcError::BadReply { method: method.to_owned(), why: e.to_string() })
    }

    fn bad(method: &str, why: impl Into<String>) -> RpcError {
        RpcError::BadReply { method: method.to_owned(), why: why.into() }
    }

    /// `checkHealth`: `Ok(())` when the server answers `null`.
    pub fn check_health(&self) -> Result<(), RpcError> {
        self.call::<()>("checkHealth", json!([]))
    }

    /// `getZoneId`: the zone every signature binds to.
    pub fn get_zone_id(&self) -> Result<[u8; 32], RpcError> {
        let hex: String = self.call("getZoneId", json!([]))?;
        if hex.len() != 64 || hex.bytes().any(|c| !matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(Self::bad("getZoneId", "not 64 lowercase hex digits"));
        }
        ids::bytes32_from_hex(&hex).ok_or_else(|| Self::bad("getZoneId", "not hex"))
    }

    /// `getLastBlockId`.
    pub fn get_last_block_id(&self) -> Result<u64, RpcError> {
        self.call("getLastBlockId", json!([]))
    }

    /// `getBlock`: the Borsh bytes of the block, `None` for an unknown id.
    pub fn get_block(&self, block_id: u64) -> Result<Option<Vec<u8>>, RpcError> {
        let b64: Option<String> = self.call("getBlock", json!([block_id]))?;
        b64.map(|s| crate::b64::decode(&s).ok_or_else(|| Self::bad("getBlock", "not base64"))).transpose()
    }

    /// `getTransaction`: the Borsh bytes of the transaction and its block,
    /// `None` while the sequencer does not know it.
    pub fn get_transaction(&self, hash: &[u8; 32]) -> Result<Option<(Vec<u8>, u64)>, RpcError> {
        let reply: Option<(String, u64)> = self.call("getTransaction", json!([ids::to_hex(hash)]))?;
        match reply {
            None => Ok(None),
            Some((b64, block)) => {
                let bytes = crate::b64::decode(&b64).ok_or_else(|| Self::bad("getTransaction", "not base64"))?;
                Ok(Some((bytes, block)))
            }
        }
    }

    /// `getTransactionReceipt`: `None` for an unknown transaction (and for a
    /// block's trailing fee and clock transactions, `rpc/src/lib.rs:91`).
    pub fn get_transaction_receipt(&self, hash: &[u8; 32]) -> Result<Option<Receipt>, RpcError> {
        self.call("getTransactionReceipt", json!([ids::to_hex(hash)]))
    }

    fn account_from_json(method: &str, a: AccountJson) -> Result<AccountView, RpcError> {
        let mut actor_states = BTreeMap::new();
        for (program, state) in a.data.actor_states {
            let id = ids::account_id_from_base58(&program)
                .ok_or_else(|| Self::bad(method, "an actor state's program is not a base58 account id"))?;
            actor_states.insert(id, state);
        }
        Ok(AccountView { nonce: a.nonce, actor_states })
    }

    /// `getAccount`: every actor state of the account, `None` when it does
    /// not exist.
    pub fn get_account(&self, account: &[u8; 32]) -> Result<Option<AccountView>, RpcError> {
        let reply: Option<AccountJson> = self.call("getAccount", json!([ids::to_base58(account)]))?;
        reply.map(|a| Self::account_from_json("getAccount", a)).transpose()
    }

    /// `getAccountView{account_id, program_account_id}`: `None` only when
    /// the account does not exist (design 2.4 item 4).
    pub fn get_account_view(&self, account: &[u8; 32], program: &[u8; 32]) -> Result<Option<AccountView>, RpcError> {
        let selector = json!({"account_id": ids::to_base58(account), "program_account_id": ids::to_base58(program)});
        let reply: Option<AccountJson> = self.call("getAccountView", json!([selector]))?;
        reply.map(|a| Self::account_from_json("getAccountView", a)).transpose()
    }

    /// `getAccountBalance` (`u128`).
    pub fn get_account_balance(&self, account: &[u8; 32]) -> Result<u128, RpcError> {
        self.call("getAccountBalance", json!([ids::to_base58(account)]))
    }

    /// `getAccountsNonces`, in the order given.
    pub fn get_accounts_nonces(&self, accounts: &[[u8; 32]]) -> Result<Vec<u128>, RpcError> {
        let list: Vec<String> = accounts.iter().map(|a| ids::to_base58(a)).collect();
        let nonces: Vec<u128> = self.call("getAccountsNonces", json!([list]))?;
        if nonces.len() != accounts.len() {
            return Err(Self::bad("getAccountsNonces", "one nonce per account expected"));
        }
        Ok(nonces)
    }

    /// `getFeeState`.
    pub fn get_fee_state(&self) -> Result<FeeState, RpcError> {
        self.call("getFeeState", json!([]))
    }
}

/// A scripted reply.
#[derive(Clone, Debug)]
pub enum Scripted {
    /// `result` (any JSON, written as text so `u128`s survive).
    Result(String),
    /// A JSON-RPC error object.
    Error(i64, String),
    /// A transport failure.
    Fail(TransportError),
    /// A raw response body.
    Raw(String),
}

/// A [`Transport`] that answers from per-method scripts, for tests (also the
/// relayer's, the admin tool's and the app's). Each method has a queue of
/// replies, each used once ([`ScriptedTransport::push`]), and an optional
/// default that answers once the queue is empty ([`ScriptedTransport::set`]).
/// Every request is recorded.
#[derive(Default)]
pub struct ScriptedTransport {
    scripts: Mutex<HashMap<String, VecDeque<Scripted>>>,
    defaults: Mutex<HashMap<String, Scripted>>,
    calls: Mutex<Vec<(String, Value)>>,
}

impl ScriptedTransport {
    pub fn new() -> ScriptedTransport {
        ScriptedTransport::default()
    }

    /// Queues `result` (JSON text) for `method`.
    pub fn push(&self, method: &str, result: &str) -> &Self {
        self.push_reply(method, Scripted::Result(result.to_owned()))
    }

    pub fn push_reply(&self, method: &str, reply: Scripted) -> &Self {
        let mut s = self.scripts.lock().unwrap_or_else(|p| p.into_inner());
        s.entry(method.to_owned()).or_default().push_back(reply);
        self
    }

    /// Sets `method`'s default reply, used whenever its queue is empty.
    pub fn set(&self, method: &str, result: &str) -> &Self {
        self.set_reply(method, Scripted::Result(result.to_owned()))
    }

    pub fn set_reply(&self, method: &str, reply: Scripted) -> &Self {
        let mut d = self.defaults.lock().unwrap_or_else(|p| p.into_inner());
        d.insert(method.to_owned(), reply);
        self
    }

    /// Every request so far: method and params.
    pub fn calls(&self) -> Vec<(String, Value)> {
        self.calls.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// How many times `method` was called.
    pub fn count(&self, method: &str) -> usize {
        self.calls().iter().filter(|(m, _)| m == method).count()
    }
}

impl Transport for ScriptedTransport {
    fn post(&self, method: &str, body: &str) -> Result<String, TransportError> {
        let request: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let params = request.get("params").cloned().unwrap_or(Value::Null);
        self.calls.lock().unwrap_or_else(|p| p.into_inner()).push((method.to_owned(), params));
        let queued = {
            let mut s = self.scripts.lock().unwrap_or_else(|p| p.into_inner());
            s.get_mut(method).and_then(VecDeque::pop_front)
        };
        let reply = queued.or_else(|| {
            let d = self.defaults.lock().unwrap_or_else(|p| p.into_inner());
            d.get(method).cloned()
        });
        match reply {
            None => Err(TransportError::Unreachable(format!("no script for {method}"))),
            Some(Scripted::Result(text)) => Ok(format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{text}}}")),
            Some(Scripted::Error(code, message)) => Ok(json!({"jsonrpc": "2.0", "id": id,
                "error": {"code": code, "message": message}})
            .to_string()),
            Some(Scripted::Fail(e)) => Err(e),
            Some(Scripted::Raw(text)) => Ok(text),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        let path = format!("{}/tests/fixtures/rpc/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    /// A transport that returns a recorded reply body as is.
    fn recorded(method: &str, file: &str) -> Rpc<ScriptedTransport> {
        let t = ScriptedTransport::new();
        t.push_reply(method, Scripted::Raw(fixture(file)));
        Rpc::new(t)
    }

    #[test]
    fn u128_survives() {
        let t = ScriptedTransport::new();
        t.push("getAccountBalance", "340282366920938463463374607431768211455");
        t.push("getAccountsNonces", "[0, 18446744073709551616]");
        let rpc = Rpc::new(t);
        assert_eq!(rpc.get_account_balance(&[1; 32]).unwrap(), u128::MAX);
        assert_eq!(rpc.get_accounts_nonces(&[[1; 32], [2; 32]]).unwrap(), vec![0, 1u128 << 64]);
        let calls = rpc.transport().calls();
        assert_eq!(calls[1].1, json!([[ids::to_base58(&[1; 32]), ids::to_base58(&[2; 32])]]));
    }

    #[test]
    fn errors_and_bad_replies() {
        let t = ScriptedTransport::new();
        t.push_reply("getLastBlockId", Scripted::Error(-31902, "not online".into()));
        t.push_reply("getLastBlockId", Scripted::Raw("{\"jsonrpc\":\"2.0\",\"id\":1}".into()));
        t.push_reply("getLastBlockId", Scripted::Fail(TransportError::Unreachable("refused".into())));
        let rpc = Rpc::new(t);
        assert_eq!(rpc.get_last_block_id(), Err(RpcError::Rpc { code: -31902, message: "not online".into() }));
        assert!(matches!(rpc.get_last_block_id(), Err(RpcError::BadReply { .. })));
        assert!(rpc.get_last_block_id().unwrap_err().is_unreachable());
        let t = ScriptedTransport::new();
        t.push("getZoneId", "\"ABCDEF\"");
        assert!(Rpc::new(t).get_zone_id().is_err());
    }

    #[test]
    fn live_shapes_parse() {
        recorded("checkHealth", "checkHealth.json").check_health().unwrap();
        let zone = recorded("getZoneId", "getZoneId.json").get_zone_id().unwrap();
        assert_ne!(zone, [0; 32]);
        let h = recorded("getLastBlockId", "getLastBlockId.json").get_last_block_id().unwrap();
        assert!(h >= 1);
        let block = recorded("getBlock", "getBlock.json").get_block(1).unwrap().unwrap();
        // BlockHeader { block_id: u64, prev_block_hash, hash, timestamp } first.
        assert_eq!(u64::from_le_bytes(block[..8].try_into().unwrap()), 1);
        assert_eq!(recorded("getBlock", "getBlock-unknown.json").get_block(u64::MAX).unwrap(), None);
        assert_eq!(recorded("getTransaction", "getTransaction-unknown.json").get_transaction(&[7; 32]).unwrap(), None);
        assert_eq!(
            recorded("getTransactionReceipt", "getTransactionReceipt-unknown.json")
                .get_transaction_receipt(&[7; 32])
                .unwrap(),
            None
        );
        let fee = recorded("getFeeState", "getFeeState.json").get_fee_state().unwrap();
        assert_eq!((fee.base_fee_exec, fee.base_fee_stor, fee.max_gas_exec), (8, 8, 10_000_000));
        assert_eq!(recorded("getAccount", "getAccount-absent.json").get_account(&[9; 32]).unwrap(), None);
        let bal = recorded("getAccountBalance", "getAccountBalance-test-account.json")
            .get_account_balance(&[0; 32])
            .unwrap();
        assert_eq!(bal, 10_000_000_000_000);
        let view = recorded("getAccountView", "getAccountView-native.json")
            .get_account_view(&[0; 32], &ids::NATIVE_TOKEN_PROGRAM_ID)
            .unwrap()
            .unwrap();
        // The balance is the native program's actor state, a u128 LE.
        let state = view.state(&ids::NATIVE_TOKEN_PROGRAM_ID);
        assert_eq!(u128::from_le_bytes(state.try_into().unwrap()), 10_000_000_000_000);
        let empty = recorded("getAccountView", "getAccountView-other-program.json")
            .get_account_view(&[0; 32], &[0xFE; 32])
            .unwrap()
            .unwrap();
        assert!(empty.state(&[0xFE; 32]).is_empty());
        assert_eq!(
            recorded("getAccountView", "getAccountView-absent.json").get_account_view(&[9; 32], &[0xFE; 32]).unwrap(),
            None
        );
        let nonces = recorded("getAccountsNonces", "getAccountsNonces.json").get_accounts_nonces(&[[0; 32]]).unwrap();
        assert_eq!(nonces, vec![0]);
    }

    #[test]
    fn documented_shapes_parse() {
        // getTransaction and a receipt for a user transaction: the shapes of
        // the source (a (LeeTransaction, BlockId) tuple; TransactionReceipt)
        // with the receipt values recorded in lez/standalone/README.md.
        let t = ScriptedTransport::new();
        t.push("getTransaction", "[\"AAEC\", 27]");
        t.push(
            "getTransactionReceipt",
            "{\"success\":true,\"fee\":{\"gas_exec\":0,\"gas_stor\":621,\"fee_base\":4968,\"tip\":0,\"refund\":0}}",
        );
        let rpc = Rpc::new(t);
        assert_eq!(rpc.get_transaction(&[1; 32]).unwrap(), Some((vec![0, 1, 2], 27)));
        let r = rpc.get_transaction_receipt(&[1; 32]).unwrap().unwrap();
        assert!(r.success);
        assert_eq!(r.fee.fee_base, 4968);
        let calls = rpc.transport().calls();
        assert_eq!(calls[0].1, json!([ids::to_hex(&[1; 32])]));
    }
}

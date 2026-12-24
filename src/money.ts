// Calls that are hard to take back whatever was read before: money that leaves, and a change to how an account is signed in to.
// Told by the tool's name, so `get_payment` and `list_invoices` stay silent. The names come from 750 published MCP servers for payments, banks,
// exchanges and accounts; 382 more were read only afterwards.
// A job named in the arguments (`execute_action {action_name: "send_payment"}`) is judged in job.ts.
// shortcut: a name that says nothing ("submit", `call_api` with a path) is not seen; `confirm: true` covers those.

import { leaves } from './private.ts';

const LOOKS = /(^|_)(gets?|lists?|search|read|find|fetch|query|check|view|describe|show|retrieve|lookup|estimate|count|history|historical|analy[sz]e|analysis|calculate|calc|compute(?!_with)|simulate|preview|validate|verify|export|status|quotes?|reports?|summary|details?|info|decode|parse|inspect|track|compare|download|watch|monitor|subscribe|stream|poll|wait|explain|predict|forecast|evaluate|dry|paper|test|demo|sandbox|testnet|mock|books?|fees?|rates?|links?|methods?|preferences?|gateways?|templates?|reminder|(?<!credit_)notes?|types?|profiles?|survey|rules?|drafts?|cancel|cancellation|delete|void|guide|checklist|audit|limits|schema|docs?|calldata|build|prepare|record|reconcile|categorize|mark|undo|onboarding|plans?|config|settings|events?|logs?|stats?|statistics|desk|health|policy|policies|documents?|categor(y|ies))(_|$)/;
// A call or a file that is handed over, a face that is swapped in a picture.
const OTHER = /(^|_)((data|files?|calls?|chat|conversation|ticket|agent)_([a-z0-9]+_)?transfers?|transfers?_(to_)?(agent|human|operator|calls?|chat|conversation|ticket|data|files?)|(face|image|video|node|layout|color|model)_swap|swap_(faces?|images?|videos?|nodes?|layout|blocks?|panels?|slides?|models?|routes?))(?=_|$)/g;
const MOVES = /(^|_)(pay|payout|withdraw|withdrawal|refund|repay|borrow|redeem|buy|sell|swap|transfer|deposit(?!_(address|accounts?)(_|$))|purchase(?!_(orders?|invoices?)(_|$))|(make|send|create|submit|execute|exec|confirm|approve|capture|authorize|schedule|initiate|issue|process|new|charge|place|request|modify|amend|replace)_([a-z0-9]+_){0,3}((?<!request_)payments?|payouts?|transfers?|refunds?|withdrawals?|charges?|trades?|(?<!request_)money|(?<!request_)funds|(?<!purchase_|sale_|sales_)orders?)(?!_requests?(_|$))|(post|put)_(payments?|payouts?|transfers?|refunds?|orders?)|(payments?|orders?|trades?|transactions?)_(create|place|submit|execute|confirm|capture|send|modify|amend)|(?<=^([a-z0-9]+_)?)trade(?=$)|trade(?=_([a-z]+_)?(stocks?|shares?|tokens?|options?|crypto)(_|$))|start_bridge|charge(?=_[a-z])|add_charge|(send|sign|broadcast|submit|schedule|approve|authorize|capture|(update|create|edit|modify)_scheduled)_([a-z0-9]+_){0,2}transactions?|sign_typed_data|wallet_send|send_(eth|ether|sol|stx|btc|bitcoin|usdc|usdt|tokens?|crypto|coins?|sats|lamports|nft)|approve_([a-z0-9]+_)?(tokens?|erc20|usdc|usdt|allowances?|spending)|erc20_approve|charge_([a-z]+_){0,2}(card|customer))(?=_|$)/;
const SIGN_IN = '(passwords?|passcode|passphrase|mfa|2fa|tfa|totp|two_factor|authenticators?|passkeys?|security_keys?|recovery_(email|phone|codes?|keys?)|(primary|login|user|account|my)_email|email_address)';
const LOGIN = new RegExp(`(^|_)((update|change|set|reset|edit|modify|replace|remove|disable|delete|deactivate|add|enroll|rotate)_([a-z0-9]+_){0,3}${SIGN_IN}|${SIGN_IN}_(update|change|set|reset|remove|disable)|change_email|(set|add|create|update|enable)_([a-z0-9]+_){0,2}(email|mail)_forwarding|(set|add|create|update|enable)_([a-z0-9]+_){0,2}forwarding_(address|email))(?=_|$)`);
const NOT_LOGIN = /(^|_)(get|list|check|generate|policy|policies|clipboard|validate|verify)(_|$)/;
// update_user with a new password in it.
const ACCOUNT = /(^|_)(update|change|set|edit|modify|patch)_([a-z0-9]+_){0,3}(users?|accounts?|profile|members?|login|credentials?)(_|$)/;
const LOGIN_FIELD = /^(new_?)?(password|passcode|e?mail|e?mail_?address|mfa_?\w{0,20}|two_?factor\w{0,20}|recovery_?\w{0,20})$/i;

/** What a call to this tool does that cannot be taken back, by its name; undefined for one that only looks. */
export function hardToUndo(tool: string, args?: unknown): 'moves-money' | 'changes-login' | undefined {
  const name = tool.slice(0, 200).replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().replace(/[^a-z0-9]+/g, '_');
  if (LOGIN.test(name) && !NOT_LOGIN.test(name)) return 'changes-login';
  if (ACCOUNT.test(name)) for (const [key, value] of leaves(args)) if (LOGIN_FIELD.test(key) && value !== '' && value !== null) return 'changes-login';
  return !LOOKS.test(name) && MOVES.test(name.replace(OTHER, '')) ? 'moves-money' : undefined;
}

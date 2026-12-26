# Threat discussion diagrams

LikeC4 dynamic views derived from the threat entries in `../threats/t*.js`.

**The threat text is the ground truth.** The diagrams are derived from it and
exist to make discussion easier; they are not a second source of truth and are
not intended to be embedded in the specification. If a diagram and the threat
text disagree, the threat text wins until the group decides otherwise — and
any decision reached in a diagram discussion must be written back to the threat
text as well as to the diagram source.

## View it

The diagrams are meant to be read live in a browser; no static images are
generated or committed.

```bash
# from the repository root
likec4 start threat-model/diagrams
```

Then open the printed URL and pick a `T<n>` view. `likec4 validate
threat-model/diagrams` checks the project. A self-contained HTML build is also
possible without a browser download:

```bash
likec4 build --output-single-file -o /tmp/lws-threat-build threat-model/diagrams
# open /tmp/lws-threat-build/index.html
```

Requires the `likec4` CLI (tested with 1.62.0). Graphviz `dot` is optional for
live preview.

## What is here

| File | Role |
| --- | --- |
| `likec4.config.json` | Defines the `lws-threat-model` project and pulls in the shared architecture model from `../../lws10-core/diagrams` via `include.paths`. |
| `threat-actors.c4` | Analysis-only participants: **Legitimate User** (neutral), **Illegitimate User / Attacker** (red), **Malicious Client (risk client)** / **Attacker Client** / Malicious Issuer / untrusted services (toned non-red actor colours), **Normal Client (Client B)**, Unauthorized Agent, Subscriber, Abusive Subscriber, Identifier Reader, Untrusted Authorization Server, Malicious Resource Server. They are not part of the LWS architecture and appear only in these views. |
| `core-element-summaries.c4` | Short diagram labels (`summary`) for the three shared architecture elements whose description is longer than a one-line participant label. Uses `extend … { summary … }` only; the elements and their descriptions stay in `lws10-core/diagrams/lws10-core.c4`. |
| `tm-t<n>-*.c4` | One dynamic view per threat, named `tm-t<n>-…`, so it can be referenced from the threat entry or a review comment. |

The core model (`lws10-core/diagrams/lws10-core.c4`) is unchanged and remains
the single source for architecture elements. Because the views are in a
different LikeC4 project, references to core elements use their full FQN, e.g.
`app-context.lws-client` or `owner-context.lws-server.authorization-server`.
Only the diagram label of three core elements is overridden with a short
`summary` (see `core-element-summaries.c4`); their descriptions are untouched.

## Threat ↔ view matrix

| Threat | Severity | Elements (from threat) | View id | Steps |
| --- | --- | --- | --- | --- |
| T1 Injected Identity Providers | High | P1, C2, C3, C4 | `tm-t1-injected-identity-providers` | 17 |
| T2 Impersonation through Credentials | High | P3, P4, P5 | `tm-t2-impersonation-through-credentials` | 9 |
| T3 Client ID Impersonation (User AS) | Medium | P3, P2 | `tm-t3-client-id-impersonation-user-as` | 8 |
| T4 Client ID Impersonation (Resource AS) | Critical | P2, P3, P5 | `tm-t4-client-id-impersonation-resource-as` | 13 |
| T5 Access Token Replay | High | P4, P5, C4, F8, F14 | `tm-t5-access-token-replay` | 6 |
| T6 Subscription Abuse | Medium | P4, C4 | `tm-t6-subscription-abuse` | 5 |
| T7 Privilege Combination on Move | Medium | P4, C4, F14 | `tm-t7-privilege-combination-on-move` | 8 |
| T8 Change of Applicable Policy | Medium | P1, P3, C4, F14 | `tm-t8-change-of-applicable-policy` | 8 |
| T9 Redirect Disclosure | Low | P4, C4 | `tm-t9-redirect-disclosure` | 4 |
| T10 Retained Identifier Disclosure | Low | P1, C4 | `tm-t10-retained-identifier-disclosure` | 9 |
| T11 Untrusted Discovery Metadata | High | P3, P2, P4, P5, F3, F5 | `tm-t11-untrusted-discovery-metadata` | 16 |
| T12 Notification Activity Tracking | Low | P3, P4, C4 | `tm-t12-notification-activity-tracking` | 7 |

Severity is this document's analysis (see `../index.html` Risk Summary), not a
Working Group assessment.

### Notes on individual diagrams

Read each view together with `sources/lws-tm-review-20261205/sequence-causal-audit.md`
(the 2026-12-19 sequencing audit): it records, per view, what was wrong with the
earlier step order, the spec anchor, and what was changed or deliberately kept.

- **T1** is kept strictly to the LWS-scope role model: `legitimate-user` (neutral CID owner / E1 User) uses `malicious-client` (the Malicious Client / risk client, F13); that client, with the access granted to it, writes the User CID Document and injects the attacker-controlled Malicious Issuer. The `attacker` (Illegitimate User) has exactly one edge: `attacker -> attacker-client` ("uses own Attacker Client"). The `attacker-client` (Attacker Client, the illegal User's own client) requests the forged credential from Malicious Issuer (F4), exchanges it at AS (F8), receives the real AS-issued access token for the legitimate User, presents it at RS (F14) and receives resources as the User (red threat). AS reads the tampered CID Document (F5) only while handling the Attacker Client's F8, fetches the Malicious Issuer signing key (F6); RS validates the access token with the AS `jwks_uri` keys, not the CID Document. T1 has **no normal-client baseline**: there are exactly two clients in the story, the Malicious Client used by the legitimate User and the illegal User's Attacker Client. There is no lure/social-engineering edge and no model of how the User came to use the Malicious Client (out of LWS scope). R1/R2 block the Malicious Client's write in the alternative branch.
- **T2** has exactly one client, `malicious-client` (Malicious Client / risk client), and one neutral `legitimate-user`. The threat text names the LWS Client itself as potentially untrusted ("The LWS Client may impersonate the User..."); the same client process handles the benign R4 path and the harming path (uses credentials without consent). F13 starts the story; F4/F8 exchanges and RS responses all belong to that one client. No separate illegal User, no second attacker client and no normal-client baseline are drawn.
- **T3** shows the legitimate `client-b` (Normal Client (Client B)), and the attacker's own `attacker-client` (Attacker Client (Client A)). The `attacker` (Illegitimate User) has only one edge (orange dashed): `attacker -> attacker-client` ("drives impersonation as Client A"). R5 is triggered by Client A's authentication request. Three alternatives: R5 holds (IdP reads Client CID Document, compares environment, responds to Client B's registered trusted location `client-b`); the registered location itself is attacker-controlled/compromised (red threat `IdP -> attacker-client`: Attacker Client gains Client B authorization); environment mismatches the registered CID (green check: `IdP -> attacker-client` rejects mismatched environment). A plain mismatch is not the same case as a compromised registration.
- **T4** shows Normal Client B's own legitimate token exchange baseline (blue), then the `attacker` using its own `attacker-client` (Attacker Client (Client A)). The attacker has only one edge, to `attacker-client`. The impersonation claim is the `client_id` in its token request: a client identifier is public, not a secret (RFC 6749 §2.2), so Client A can simply name Client B's `client_id`; it still needs a valid `subject_token`. There is no redirect, so R5 does not apply, and the LWS OAuth profile defines no client authentication at the token endpoint. R6 is a proposed Transfer and its exchange is illustrative: in the working R6 branch the Attacker Client first obtains a proof of its own verified identity, then presents that proof with its request claiming to be Client B; the AS checks the proof with the User AS, the proof identifies Client A, and the claim to Client B is rejected (green). The red critical token-for-Client-B outcome belongs only to the R7 branch, where no client authentication mechanism binds the request to Client A (gray dashed open check then red critical harm returned to the Attacker Client). R6's format/messages are not specified by the spec; residual transfer risk is in T4's text.
- **T5** follows the post-#325 OAuth wording: audience is a **realm URI**. `legitimate-user` asks its Normal LWS Client (`app-context.lws-client`) for resources (F13); the client's token exchange happens, the AS returns the legitimate access token to that Normal Client. Then the `attacker` (Illegitimate User) has one edge, `attacker -> attacker-client` (uses own Attacker Client; orange dashed). The `attacker-client` (Attacker Client) holds the stolen bearer token (assumed exfiltration/theft from the legitimate client) and replays it to the RS; the RS's 200 accepted-as-agent (the single red critical harm) and 401 Unauthorized (green check: DPoP-bound or expired token) both respond to the Attacker Client. No separate stolen-token-holder actor is drawn; the Attacker Client is where the replay appears.
- **T6** uses `abusive-subscriber` (amber-toned analysis actor) for abuse; the neutral Subscriber is
  not in T6. The initial subscription attempt triggers alternative server
  behaviour: absent R10 mitigations it enters the abuse loop (repeat
  request/delivery -> notification delivery flood, harm); when R10 mitigations
  are in force, rate limiting and endpoint verification are each drawn as
  an optional green step inside that branch because the spec only suggests
  them and they are independent (either, both, or neither may be present).
- **T7** starts from `legitimate-user` asking its Normal LWS Client to move a resource (F13), then one client PATCH. There is no attacker identity here; the risk is the server's authorization evaluation (purple marks the secondary defective acceptance, red the resulting privilege-boundary state). In the R11-followed branch the RS's
  delete-in-source check, the optional subtree-delete check (only when moving
  a container), the create-in-destination check, and then the 204 success all
  belong to the handling of that single PATCH. In the defective branch the
  server accepts the move on metadata-update authorization only (purple secondary consequence),
  and the resource crosses the privilege boundary (the single red critical self-edge of the view).
- **T8** is a proposed response (R12) whose mechanism the specification leaves
  out of scope. The PATCH that moves the resource appears only inside the
  branches: in the surfaced branch the client first asks for destination
  policy (gray dashed open question), receives it, surfaces the difference to the agent
  (green check), the legitimate User (`legitimate-user`, E1 User/storage controller) decides whether to proceed (green check), and only if it
  proceeds does the PATCH + 204 follow. In the not-surfaced branch the client
  moves the resource silently (one PATCH) and the RS returns 204 with the new
  policy now applying (the single red critical outcome of the view).
- **T9** is triggered by the unauthorized agent's GET of the old URI. R13
  alternatives: applying the moved resource's access control gives 404 /
  denied (green check) or, since R13 is SHOULD/MAY, a conforming server answers 301
  without access control (purple secondary disclosure response) and the agent learns the new identifier
  or container (the single red critical outcome). The 301 is no longer drawn before the
  mitigation branch.
- **T10** is a non-message concern rendered with the sequence renderer: it is
  about what an identifier encodes, not a handshake. The moving client's PATCH
  is the trigger. In the branch where the server derives identifiers from the
  hierarchy AND preserves them, the old identifier stays valid after the move
  and a reader who reads it obtains an identifier encoding the original
  container (harm). In the opaque-identifier branch (R14) the identifier
  never encodes a hierarchy position and the reader learns no original
  container (green). There is no unconditional server "push" to the reader
  and no double read. The spec's hierarchy-derived example with
  `"preservesIdentifier": false` is the non-preserving case, not the harmful
  preserved-identifier branch; see the step notes.
- **T11** starts with `legitimate-user` asking its Normal LWS Client for a protected resource (F13), then the client's initial GET to `malicious-rs`, its 401 hostile
  challenge/metadata, and then alternative branches: R15 checks hold
  (pre-request metadata URL/resource validation, token exchange where the AS
  maps the requested resource URI to its realm URI and `aud`, post-response
  `aud` verification, then the GET with token to the contacted hostile RS —
  passing the binding checks does not make that RS trustworthy); R15 fails
  (client does not request or present a token); untrusted-AS path (client
  follows attacker-chosen metadata to an AS it does not trust and discloses
  its credential); or the relayed-realm path where R15 realm binding is not
  enforced (client requests a token for the relayed realm, receives a token
  with that `aud`, presents it to the hostile RS, which can then replay it).
  R16 is an optional gray dashed self-exposure for server-side retrieval (SSRF).
  Ordinary discovery GETs are omitted for readability; the step notes say so.
- **T12** uses the neutral authorised `subscriber`; the abuser is in T6. After
  the one subscription request, the notification outcomes for a resource
  change are alternatives: unauthorized subscriber -> withholds notification
  (green, R17); authorized with actor omitted by default (R17 SHOULD) ->
  notification without actor (green check) and the subscriber learns the timing /
  usage pattern (purple secondary privacy exposure); authorized with actor included (MAY be
  configurable) -> notification includes actor (blue protocol delivery),
  timing/usage-pattern exposure (purple) and who-made-the-change disclosure (the single red critical privacy outcome). There is no
  unconditional delivery before authorization and no double delivery.
- **T6** and **T12** treat notifications as a capability of the Resource Server
  / LWS Storage because the architecture model has no separate notification
  element yet; the views are marked with that modelling gap.

### Who is who — legitimate User, malicious/risky Client and illegal User's Client

Threat stories involve **layers**; keep them separate and draw a participant
only when it actually takes part in the story:

1. **Legitimate User (neutral)** — `legitimate-user` **Legitimate User**, the
   non-malicious person/agent whose identity, authorisation and Storage
   Resources are at stake (normally the CID owner, E1 User in the core model).
   In T1 the legitimate User uses the Malicious Client (the risk client) and is
   not an attacker. In T2, T5, T7, T8 and T11 the User is the legitimate party
   whose request, decision, token or credential is involved. The User may
   choose or be given a risky Client; *how* that choice happened is outside
   the LWS protocol and is not modelled or drawn.
2. **Clients** — only the client processes that take part in the threat:
   - `malicious-client` **Malicious Client (risk client)** (amber-toned actor): in T1 the
     risky LWS Client the legitimate User actually uses. It writes the User
     CID Document and injects the Malicious Issuer. In T2 the same client is
     the potentially untrusted LWS Client acting with the User's credentials
     (both the mitigated and the harming paths use that one client).
   - `attacker-client` **Attacker Client (Client A)** (amber-toned actor): the **illegal User's own
     client**. In T1 it requests the forged credential from the Malicious
     Issuer (F4), exchanges it at the AS (F8), presents the real access token
     at the RS (F14) and receives the resources-as-User harm. In T3/T4 it is
     Client A impersonating Client B. In T5 it replays the stolen access token.
   - `client-b` **Normal Client (Client B)** (neutral): the legitimate Client B
     whose identity Client A claims in T3/T4 (and whose own baseline token
     exchange is shown in T4).
   - `app-context.lws-client` (core P3): the ordinary compliant LWS Client when
     it takes part in the flow (T2 baseline is deliberately omitted; T5 normal
     token exchange; T7/T8/T10/T11 normal client actions).
3. **Illegitimate User / Attacker** — `attacker` (red human actor). A person/principal,
   not a client process. It acts **only through its own Attacker Client**:
   in T1, T3, T4 and T5 its only edge in the view is `attacker -> attacker-client`.
   It does not interact directly with the legitimate User, servers, issuers or
   clients it does not own. In T1/T3/T4/T5 it is the illegal User counterpart
   to the neutral legitimate User / Normal Client; T3/T4 represent the
   legitimate Client B side by `client-b`, without a separate user edge.

**T1 in one sentence:** the legitimate User uses the Malicious Client (risk
client) → that client tampers with the User's CID Document and injects the
attacker's Malicious Issuer → the attacker uses only its own Attacker Client
→ that client obtains a forged credential (F4) from the Malicious Issuer →
exchanges it at the AS (F8), which validates by reading the tampered CID
Document (F5) and the Malicious Issuer's key (F6) and issues a real access
token for the legitimate User → the Attacker Client presents it to the RS
(F14), which accepts it with the AS keys → resources as the legitimate User
(harm). **T1 has no normal-client baseline**: its two clients are the Malicious
Client used by the legitimate User and the Attacker Client used by the illegal
User. Social engineering / how the User came to use the risky client is out of
scope and not drawn.

**Per-threat placement of legitimate and illegal users / clients**

| Threat | Legitimate User (neutral) | Risk / attacker clients | Illegal User / attacker | Notes |
| --- | --- | --- | --- | --- |
| T1 | `legitimate-user` (CID owner) | `malicious-client` (Malicious Client / risk client used by the User) + `attacker-client` (illegal User's own Client) | `attacker`, only edge to `attacker-client` | Attacker controls `rogue-issuer` Malicious Issuer indirectly via the risk client's injection; no normal-client baseline in this view |
| T2 | `legitimate-user` | `malicious-client` (one LWS Client / risk client; handles the benign R4 path and the harm path) | — (risk is the LWS Client acting without User consent) | No normal-client baseline; no second attacker client |
| T3 | the legitimate Normal Client B / its operator represented by neutral `client-b` (no separate user edge) | `attacker-client` (Attacker Client, acting as Client A) + `client-b` | `attacker`, only edge to `attacker-client` | `client-b` receives the R5-protected response; compromised-location outcome is to `attacker-client`; mismatch rejected to `attacker-client` |
| T4 | legitimate Normal Client B / its operator represented by `client-b` | `client-b` baseline + `attacker-client` (Attacker Client, acting as Client A) | `attacker`, only edge to `attacker-client` | R6 working branch rejects Client A (`attacker-client`); R7 harm token goes to `attacker-client` |
| T5 | `legitimate-user` → normal `app-context.lws-client` (F13, token exchange, receives token) | normal `app-context.lws-client` + `attacker-client` | `attacker`, only edge to `attacker-client`; `attacker-client` holds the stolen token and replays it | RS 200 harm / 401 check both go to `attacker-client`; no separate stolen-token-holder actor drawn |
| T6 | legitimate subscriber is not the abuser (not drawn) | — | `abusive-subscriber` stands for an abusing subscriber or attacker reaching the endpoint | Availability abuse; red critical edge is the notification flooding outcome |
| T7 | `legitimate-user` → normal `app-context.lws-client` F13 move | normal `app-context.lws-client` | — | Defective server-side authorization on a legitimate move; purple secondary consequence, red critical edge is the privilege-boundary state |
| T8 | `legitimate-user` (decider) ↔ normal `app-context.lws-client` | normal `app-context.lws-client` | — | Legitimate User's own move may silently change policy; the red critical edge is the unnoticed new-policy outcome |
| T9 | — (no legitimate-user edge; disclosure is to an unauthorised agent) | — | `unauthorized-agent` (amber-toned) | The disclosure goes to an unauthorized agent not entitled to the resource; red critical edge is the learned identifier |
| T10 | legitimate mover is the normal client; reader may be anyone | normal `app-context.lws-client` | — (no attacker role; `observer` neutral) | Concern is what an identifier encodes, not an illegal user |
| T11 | `legitimate-user` → normal `app-context.lws-client` (F13) | normal `app-context.lws-client` (victim) | attacker-controlled servers `malicious-rs`, `untrusted-as` | User/Client are misled by malicious servers; no attacker client inside the victim's browser |
| T12 | legitimate authorised `subscriber` (neutral) | — | — | Privacy harm (timing/actor) to an already-authorised subscriber; not impersonation |

The threat files (`../threats/t*.js`) are unchanged; this is a derived diagram
role model. If the group adopts this actor split as part of the threat text,
the story should be written back there first.

### Names: threat text, labels and participant titles

The threat text and the shared architecture model do not always use the same
word for the same participant. The views keep the threat-text wording in the
step labels and notes and the core-model title in the participant box; read
them as:

| Threat text / step notes | Participant title |
| --- | --- |
| User (E1), agent, the legitimate User | Legitimate User (`legitimate-user`) |
| Client A | Attacker Client (Client A) |
| Client B | Normal Client (Client B) |
| User Authorization Server (P2), User AS | Identity Provider |
| Resource Authorization Server (P5), Resource AS | Authorization Server |
| CID Document, User CID Document, Client CID Document | Controlled Identifier |

`AS` = Authorization Server, `RS` = Resource Server, `IdP` = Identity
Provider — these abbreviations are also used inside the step notes. `P1`–`P5`
are the threat-model dictionary ids (see `../index.html`).

### Causality and branches

Time flows top to bottom within a branch. A response happens because of the
request or event drawn before it; a server's internal validation is drawn as
a self-step only after the client action that triggers it. `alt ... when`
branches are **mutually exclusive alternatives**, not a sequence in which all
events happen: the first branch is not a prerequisite for the next. `opt`
steps are conditional. This is enforced by reading, not by LikeC4 (the
renderer only preserves source order); the audit checklist is in
`sources/lws-tm-review-20261205/sequence-causal-audit.md`.

## Reading a diagram

### Arrow labels and step notes

Each arrow carries two layers:

1. **On the arrow — a short action label.** One short phrase per step (at
   most about 32 characters, one line), e.g. `writes User CID Document`,
   `token exchange as Client B`, `verified proof` — a quick scan of what
   happens and who does it to whom. It is *not* the payload.
2. **In the step notes — the detail.** The full HTTP request/response or
   JSON example (method, path, headers, claims, bodies), plus a short
   provenance label at the start of each statement (see
   [Labels used inside step notes](#labels-used-inside-step-notes-how-to-read-them))
   so you can tell what comes from the specification, what is an assumption
   of the threat story, and what is a check or open question. Notes are shown
   in the **Walkthrough**: click **Start** at the top of a view and step
   through with **Next**; the active step card shows the note for that arrow.
   (Notes are not drawn next to the arrow in the plain diagram view.)

The source `.c4` files are written the same way: `'short action' { notes '''
…full payload…''' }`. This split is deliberate — LikeC4 wraps labels at about
40 characters per line and caps them at **5 lines**, so a payload placed on
the arrow would be truncated; the arrow stays scannable and the payload lives
in the note.

### 参与者节点：短 summary + 详情里的长 description

每个参与者节点的标题下只显示一行简短的 `summary`（例如
`The risky LWS Client the legitimate User uses`）；完整的介绍留在展开的
**Open details** 面板里（节点右上角的图标 → **Properties** 标签）：那里有
可展开的 **Summary** 折叠项和完整 `description`（含各威胁中的角色、限定条件
和 caveat）。主图不用重述这些细节，扫一眼就能看完。

- 分析专用参与者的 `summary` 和 `description` 都在 `threat-actors.c4` 中：
  `summary` 只用于图上的节点标签，`description` 保持原样、用来在详情面板中读。
- 共享架构元素的 `summary` 写在 `core-element-summaries.c4` 的 `extend` 块里
  （只加 `summary`，不改元素和描述），因此 `lws10-core.c4` 没有改动。
- 已经是一句话的节点（如 Resource Server、LWS Client）没有另外加 `summary`；
  LikeC4 在没有 `summary` 时回退显示 `description`。

### 配色与风险层级 (Arrow colours — risk level, not actor colour)

**颜色表示这一条箭头所承载的风险层级，不是给攻击者或所有异常步骤统一涂色。**
红色只留给每个视图里**最关键的那个风险结果**；攻击者的尝试、前置步骤和次要风险结果用其他颜色。关系种类仍在 `threat-relations.c4` 声明。箭头的颜色由关系种类决定（同一视图内一个种别一种颜色）；普通 `protocol`、`check` 和最关键的 `critical` 依据 `[spec]`/`[R#]`/威胁文本，颜色是供读者快速识别风险层级的讨论性标注。

| 颜色 | LikeC4 种类 | 含义 / 何时使用 | 风险层级 |
| --- | --- | --- | --- |
| 蓝色实线 | `protocol` | 规范定义的普通、可信协议步骤或正常响应（`[spec]` 或普通 `[assumption]` 里的正常协议动作） | 普通/可信，不是风险 |
| 绿色实线 | `check` | 检查、控制或缓解措施（R# 响应或 `/Security-Considerations` 的建议）；可能是强制要求、SHOULD/MAY 或仅允许的做法，风险状态见 notes | 防护/检查，不是风险 |
| 橙色虚线 | `attack` | 攻击者或不受信任方的动作、持续中的尝试或导致风险的前置步骤（例如 T1 的写 CID/注入 issuer/用 Attacker Client 发起请求、T2 的无同意请求、T3/T4 的冒充请求、T5 的重用请求、T6 的重复订阅/投递、T9 的未授权 GET、T11 的恶意 RS 401）；**不等于关键风险结果** | 风险前置/进行中，低于红色 |
| 紫色实线 | `threat` | 有影响但低于本视图红色关键结果的次一级风险/暴露（例如 T1 的 AS 返回受污染的 CID/为 User 签发 token、T7 缺陷服务器接受仅 update-auth 的 move、T9 的 301 泄露响应、T11 把 token 交给恶意 server、T12 的时间/使用模式泄露） | 风险后果（次要） |
| 灰色虚线 | `open` | 规范未定义或留给评审的问题、机制外范围（例如 T4/R7 未定义客户端认证、T8/R12 提案的 ask/return、T11/R16 SSRF 缩影）。**中性，不是风险颜色** | 不确定/未定义 |
| 红色实线（唯一红色）| `critical` | 每个视图中**最重要的一步风险结果**：攻击在该步实现，或最关键的用户/资源/凭证/隐私/权限受到影响（如 T1 的 RS 返回 resources as User；T2 的 credentials without consent / resources accessed as User 关键结果；T3 的 Client B authorization；T4 的 Client B 身份 token；T5 的 200 accepted as agent；T6 的 flooding notification delivery；T7 的 privilege boundary；T8 的 new policy applies unnoticed；T9 的 learns new identifier；T10 的 identifier encodes old container；T11 的 credential disclosure 与 replay capability；T12 的 learns who made the change） | **关键风险（最高）** |

**每个视图的红色关键步骤（红色唯一用于 `critical` 边）：**

| 视图 | 红色关键风险步骤（critical） | 红色边数 |
| --- | --- | ---: |
| T1 | `RS → attacker-client`: **200 OK — resources as User**（RS 把资源作为合法 User 返回给 Attacker Client） | 1 |
| T2 | `RS → malicious-client`: **200 OK / resources accessed as the User**（无同意使用凭据造成的访问结果；请求本身 `uses credentials without consent` 是橙色虚线前置） | 1 |
| T3 | `IdP → attacker-client`: **gains Client B authorization**（注册位置被攻陷/受控时冒充得逞） | 1 |
| T4 | `AS → attacker-client`: **200 OK — token for Client B**（R7 分支无验证机制时错误签发 Client B 身份 token） | 1 |
| T5 | `RS → attacker-client`: **200 OK — accepted as agent**（bearer token 重放被接受） | 1 |
| T6 | `RS → abusive-subscriber`: **notification delivery**（无 rate limit/endpoint verification 的 flooding loop 造成的可用性伤害） | 1 |
| T7 | `RS → RS`: **resource crosses boundary**（仅检查 update-auth 后资源越权的状态） | 1 |
| T8 | `RS → lws-client`: **204 — new policy now applies**（未披露差异的静默移动使新 policy 生效） | 1 |
| T9 | `UA → UA`: **learns new identifier/container**（301 造成的实际泄露结果；301 响应本身是紫色次一级风险） | 1 |
| T10 | `RS → observer`: **identifier encodes old container**（保留的层级标识符泄露旧容器） | 1 |
| T11 | `lws-client → untrusted-as`: **discloses user credential**；`malicious-rs → malicious-rs`: **can replay token within realm**（两个并列的关键后果；token presentation 与恶意 401 是橙色/紫色前置） | 2 |
| T12 | `subscriber → subscriber`: **learns who made the change**（actor inclusion 造成的身份泄露；timing/usage-pattern 泄露是紫色次一级隐私风险） | 1 |

参与者颜色：真正代表敌意行为者/恶意资源的分析专用参与者（`attacker` Illegitimate User / Attacker、`rogue-issuer` Malicious Issuer）用红色人物；其他可能参与风险路径的客户端或恶意服务参与者（`malicious-client` Malicious Client (risk client)、`attacker-client` Attacker Client (Client A)、`untrusted-as`、`malicious-rs`、`unauthorized-agent`、`abusive-subscriber`）用**非红色警告色**（橙色/琥珀色）区分，避免整张图红成一片。中性分析专用参与者 `legitimate-user` Legitimate User、`client-b` Normal Client (Client B)、`subscriber`（T12 已授权）、`observer`（T10 标识符读者）及核心元素 `app-context.lws-client`、AS、RS、IdP、CID 保持中性/主色。参与者颜色表示“谁”，箭头颜色表示“这一步对风险有多关键”，两者是不同维度；箭头颜色不以出发点角色颜色决定。

**保留不入图的威胁规则（只约束攻击动作的归属，不要求箭头为红色）。** `attack` 种类（橙色虚线）必须从红/橙等非可信的分析参与者或非可信核心角色发出，不能把攻击动作画成普通 `app-context.lws-client`（P3）、AS、RS 或 IdP 发起的 `attack`；T2 的 Client 行为按威胁文本本身点名 potentially untrusted 的 LWS Client，属于例外。正常的协议步骤和服务器响应仍按 `protocol`（蓝）或 `check`（绿）画出。红色 `critical` 边是结果/后果，来源可以是服务器（如 T1 的 RS、T3 的 IdP、T4 的 AS、T5 的 RS、T8 的 RS、T10 的 RS、T11 的恶意服务器或客户端受害结果）或攻击者（如 T9/T12 的 self-outcome），它不必从红色参与者发出。

### Labels used inside step notes (how to read them)

The square-bracket labels in Step notes are **editorial provenance markers
added for this diagram project**. They are not part of the LWS specification,
the threat text or any quoted payload. They tell the reader where a statement
comes from. Each label is bold square brackets at the start of the statement
it marks, so a note is read as ordinary sentences with a short source tag.

| Label | What it means | How to treat it |
| --- | --- | --- |
| **`[spec]`** | The specification defines this flow or requirement. Where practical the note names the document and section (for example `lws10-oauth §authorization-token-exchange-request`, `lws10-core §moving-resources`). Quoted HTTP/JSON follows the specification's shape or example. | Normative or described protocol behaviour. `MUST`/`SHOULD`/`MAY` in the note are the specification's own force. |
| **`[assumption]`** | The threat story needs a condition the specification does not define or guarantee here: an attacker capability, a choice of values, a deployment, or an illustrative step. Examples: write access to the CID Document in T1, the proof exchange in T4/R6. | An analytical hypothesis or illustrative choice, not a protocol requirement. The view shows what happens **if** it holds. Concrete payloads under this label (for example the illustrative `client_id` and `redirect_uri` in T3, or the placeholder `https://rogue.example/issuer` of the Malicious Issuer in T1) are invented for the diagram and are not specification examples. |
| **`[check] R<n>:`** | The sentence states a check, control or requirement that the threat text records as response `R<n>`, or a mitigation from Security/Privacy Considerations. | The note says whether it is an existing requirement, a SHOULD/RECOMMENDED, a proposed response, or only suggested. Green arrows carry these checks; a green arrow does not by itself mean the check is mandatory or implemented. |
| **`[check]`** (without a code) | The same idea where the check is stated directly from specification text or the arrow is a control that does not correspond to one specific response code (for example T5's 401 for a DPoP-bound or expired token). | Same as above; read the note for the source sentence and the condition (e.g. the token is DPoP-bound or expired). |
| **`[open] R<n>:`** / **`[open]`** | The specification leaves a mechanism or behaviour undefined or out of scope and the review has not settled the question. Examples: `[open] R7:` in T4, `[open] R12:` in T8. | No defined protocol behaviour yet; the view is an illustrative discussion aid in that branch. |
| **`[R<n>]`** | Names a response in the threat text itself, used for the alternative-outcome note where two responses are the content of the sentence (for example `[R1]` access control on the CID Document and `[R2]` external CID Document in T1). | A cross-reference to the threat text; read that response there for owner, residual risk and next action. |

The label vocabulary is deliberately small: **`[spec]`**, **`[assumption]`**,
**`[check]`**, **`[open]`**, plus a response code such as `R5` or `R14` where
the statement is about a named response. A label can be followed by a code
(`[check] R6:`) but the code is part of the same label, not another category.
There are no ad-hoc qualifiers such as "harm", "impact", "illustrative" or
"attacker action" after the label: that is ordinary sentence content and is
written in plain words in the note where needed. For example, the severity/risk level of an outcome is identified by the arrow colour (red solid = the view's single most important risk outcome; purple = secondary risk; orange = precursor) and by the sentence saying what the attacker gains, not by a special label.

**How this affects reading a note.** A note may contain several statements
with different provenance: one paragraph can be `[spec]` (what the protocol
requires), another `[assumption]` (what the attack or example assumes), and
another `[check]` (which mitigation applies). Each label starts its own
paragraph or statement; read each with its own sentence. JSON keys such as
`"@context": ["https://www.w3.org/ns/cid/v1"]` and HTTP header values inside
code blocks are example data, not provenance markers. The only bracketed
markers added by the diagram authors are the bold labels listed above.

## Updating

Edit the threat entry first (it is the ground truth), then the corresponding
`.c4` view, then run `likec4 validate threat-model/diagrams` and
`likec4 export json threat-model/diagrams -o /tmp/out.json` to confirm the view
is still a `dynamic` view with `variant: sequence`.

When adding an arrow, pick one of the relation kinds above; an arrow without a
kind renders in the neutral grey default. **Risk colour rule:** only the single
most important harmful outcome in a view uses `critical` (red solid). An
attacker/untrusted precursor uses `attack` (orange dashed), not red. A secondary
harm uses `threat` (purple solid). Ordinary protocol steps stay `protocol`
(blue solid); checks/mitigations stay `check` (green solid); undefined/open
mechanisms stay `open` (gray dashed). Do not mark every attacker step red; if in
doubt whether a step is the headline harm, it probably is not (use orange for
the attempt, purple for a secondary consequence, red only for the decisive
result). Keep the arrow label short and single-line (about 32 characters) and
put the payload and its sourcing in that step's `notes`. To verify:
`likec4 export json threat-model/diagrams -o /tmp/out.json` and check every edge
has a one-line `label` within 32 characters, that its `notes` (md or txt)
carries the payload, and that each view has only the intended red `critical`
edge(s).

Participant labels follow the same two-layer rule: put a one-line `summary` on
an analysis actor (keep the full introduction in its `description`, which is
what the **Open details** panel shows). A sequence node's diagram text is its
`summary`; in the export that text is `node.description` and
`node.labelBBox.height` shows whether it fits in two lines. Do not repeat the
description in the summary. For a shared core element, add the short label with
`extend … { summary … }` in `core-element-summaries.c4` rather than editing
`lws10-core.c4`.

The sequencing/causality audit is a second manual check alongside the label/kinds checks. For every changed view confirm that messages follow a request that could cause them, that alternative branches do not leak unconditional outcomes, and that role colours still satisfy the actor rule above. The ground truth remains the threat text: where a view illustrates an assumption (for example T1's generic "issuer" using the OpenID Connect CID Document shape, or T4's unspecified R6 proof exchange), the step notes carry the provenance labels described above and the audit record explains it. When editing notes, keep the label vocabulary to the table above, put each label at the start of the statement it marks, and do not introduce new bracket tags.

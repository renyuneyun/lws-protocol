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
| `threat-actors.c4` | Analysis-only participants (Attacker, Malicious Client, Normal Client (Client B), Rogue Issuer, Token Holder, Unauthorized Agent, Subscriber, Abusive Subscriber, Identifier Reader, Untrusted Authorization Server, Malicious Resource Server). They are not part of the LWS architecture and appear only in these views. |
| `tm-t<n>-*.c4` | One dynamic view per threat, named `tm-t<n>-…`, so it can be referenced from the threat entry or a review comment. |

The core model (`lws10-core/diagrams/lws10-core.c4`) is unchanged and remains
the single source for architecture elements. Because the views are in a
different LikeC4 project, references to core elements use their full FQN, e.g.
`app-context.lws-client` or `owner-context.lws-server.authorization-server`.

## Threat ↔ view matrix

| Threat | Severity | Elements (from threat) | View id | Steps |
| --- | --- | --- | --- | --- |
| T1 Injected Identity Providers | High | P1, C2, C3, C4 | `tm-t1-injected-identity-providers` | 13 |
| T2 Impersonation through Credentials | High | P3, P4, P5 | `tm-t2-impersonation-through-credentials` | 9 |
| T3 Client ID Impersonation (User AS) | Medium | P3, P2 | `tm-t3-client-id-impersonation-user-as` | 6 |
| T4 Client ID Impersonation (Resource AS) | Critical | P2, P3, P5 | `tm-t4-client-id-impersonation-resource-as` | 10 |
| T5 Access Token Replay | High | P4, P5, C4, F8, F14 | `tm-t5-access-token-replay` | 6 |
| T6 Subscription Abuse | Medium | P4, C4 | `tm-t6-subscription-abuse` | 5 |
| T7 Privilege Combination on Move | Medium | P4, C4, F14 | `tm-t7-privilege-combination-on-move` | 7 |
| T8 Change of Applicable Policy | Medium | P1, P3, C4, F14 | `tm-t8-change-of-applicable-policy` | 7 |
| T9 Redirect Disclosure | Low | P4, C4 | `tm-t9-redirect-disclosure` | 4 |
| T10 Retained Identifier Disclosure | Low | P1, C4 | `tm-t10-retained-identifier-disclosure` | 6 |
| T11 Untrusted Discovery Metadata | High | P3, P2, P4, P5, F3, F5 | `tm-t11-untrusted-discovery-metadata` | 14 |
| T12 Notification Activity Tracking | Low | P3, P4, C4 | `tm-t12-notification-activity-tracking` | 5 |

Severity is this document's analysis (see `../index.html` Risk Summary), not a
Working Group assessment.

### Notes on individual diagrams

- **T4** and **T3** are the same impersonation mechanism at two different
  authorization servers; they are kept as separate views because T3 can use a
  redirect-based check and T4 has no redirect. T4's second `alt` branch records
  that R7's verification mechanism is still unspecified.
- **T1, T3 and T4 each show two clients.** T1 shows the Normal Client
  (`app-context.lws-client`, P3) doing its ordinary F3 discovery alongside the
  red `malicious-client` that writes the CID Document and presents the forged
  token. T3 shows the legitimate `client-b` (Normal Client (Client B)) and the
  impostor `malicious-client` (Client A). T4 shows Client B's own legitimate
  token exchange first, then the malicious Client A's impersonation. The
  normal client is never replaced by the malicious one. T2 is the exception:
  its threat text names the LWS Client itself as the potentially untrusted
  party, so the same P3 is used for both its benign and its offending steps.
  See `sources/lws-tm-review-20261205/actor-conflation-audit.md`.
- **T5** and **T11** follow the post-#325 OAuth wording: audience is a
  **realm URI**, and discovery uses the `WWW-Authenticate` `realm` /
  `resource_metadata` challenge with the two Realm Binding checks.
- **T8** is a proposed response (R12) whose mechanism the specification leaves
  out of scope; the view shows both the surfaced and not-surfaced paths.
- **T10** is drawn as a non-message concern even though it uses the sequence
  renderer (it is about what an identifier encodes, not a message exchange).
  Reviewers may prefer to discuss it from the threat text rather than the view.
- **T6** and **T12** treat notifications as a capability of the Resource Server
  / LWS Storage because the architecture model has no separate notification
  element yet; the views are marked with that modelling gap.

## Reading a diagram

Each arrow carries two layers:

1. **On the arrow — a short action label.** One short phrase per step (at
   most about 32 characters, one line), e.g. `writes User CID Document`,
   `token exchange as Client B`, `verified proof` — a quick scan of what
   happens and who does it to whom. It is *not* the payload.
2. **In the step notes — the detail.** The full HTTP request/response or
   JSON example (method, path, headers, claims, bodies) copied from the
   specification, plus the `[spec]`/`[assumption]`/`[R#]` anchor for that
   step. Notes are shown in the **Walkthrough**: click **Start** at the top
   of a view and step through with **Next**; the active step card shows the
   note for that arrow. (Notes are not drawn next to the arrow in the plain
   diagram view.)

The source `.c4` files are written the same way: `'short action' { notes '''
…full payload…''' }`. This split is deliberate — LikeC4 wraps labels at about
40 characters per line and caps them at **5 lines**, so a payload placed on
the arrow would be truncated; the arrow stays scannable and the payload lives
in the note.

### Arrow colours (the relation kinds are declared in `threat-relations.c4`)

| Arrow | Relation kind | Meaning |
| --- | --- | --- |
| blue, solid | `protocol` | a step defined by the specification |
| green, solid | `check` | a check or mitigation recorded as a response (`R#`) |
| red, solid | `threat` | a harmful outcome (the impact of the threat) |
| red, dashed | `attack` | an attacker action or an assumed step |
| amber, dashed | `open` | an open question / a mechanism the specification does not define |

Participants that represent adversaries (`attacker`, `malicious-client`,
`rogue-issuer`, `token-holder`, `unauthorized-agent`, `untrusted-as`,
`malicious-rs`, `abusive-subscriber` in `threat-actors.c4`) are drawn in red.
Neutral analysis-only participants are `client-b` (legitimate Client B),
`subscriber` (authorised subscriber in T12) and `observer` (an identifier
reader in T10). Everything blue is therefore something the specification
itself defines; red and amber are the discussion material.

**Keep the adversary separate from the ordinary architecture actor — and keep both.** A red `attack` arrow must originate from a red adversarial participant, not from an ordinary `app-context.lws-client` (P3), Resource Server (P4), Authorization Server (P5), IdP (P2), Controlled Identifier (P1) or Agent (E1). Do **not** solve this by replacing the ordinary actor with the malicious one and dropping the ordinary actor from the view: where a threat story involves both (T1, T3, T4) the normal client stays in the diagram and the malicious client is added alongside it. T1 shows the Normal Client (`app-context.lws-client`, P3) doing its ordinary F3 discovery while `malicious-client` does the writing/injection; T3/T4 show the legitimate `client-b` ("Normal Client (Client B)") alongside `malicious-client` (Client A). The one deliberate exception in which an ordinary actor is the offending party is T2, where the threat text itself names the LWS Client as the party acting without the User's consent (see the comment at the top of `tm-t2-impersonation-through-credentials.c4` and `sources/lws-tm-review-20261205/actor-conflation-audit.md`). If a new view needs an attacker, add an analysis-only `actor` here with `style { color red }`; if a normal actor also takes part, include it too.

### Legend used inside step notes

- `[spec]` — a protocol step or requirement defined by the specification, with
  the relevant section id where practical (`lws10-core`, `lws10-oauth`).
- `[R<n>]` / `[check]` — a response/verification recorded in the threat entry.
- `[assumption]` — an attacker capability or a step not defined by the
  specification.
- `[open]` — a question to settle in review.

Payloads marked **[assumption]** (for example the illustrative `client_id`
and `redirect_uri` in T3, or the invented rogue issuer URI in T1) are not
examples from the specification; examples copied from the specification name
the section they come from. When the specification gives no payload for a
step the note says so and explains why (for example the R6 proof exchanges in
T4, which the specification does not define yet).

## Updating

Edit the threat entry first (it is the ground truth), then the corresponding
`.c4` view, then run `likec4 validate threat-model/diagrams` and
`likec4 export json threat-model/diagrams -o /tmp/out.json` to confirm the view
is still a `dynamic` view with `variant: sequence`.

When adding an arrow, pick one of the relation kinds above; an arrow without a
kind renders in the neutral grey default. Keep the arrow label to a short
single-line action (about 32 characters) and put the payload and its sourcing
in that step's `notes`. To verify: `likec4 export json threat-model/diagrams -o /tmp/out.json`
and check every edge has a one-line `label` within 32 characters and that its
`notes` (md or txt) carries the payload.
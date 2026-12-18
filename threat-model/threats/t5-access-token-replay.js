(function () {
    var threat = {
        id: "T5",
        name: "Access Token Replay Within the Token Audience",
        desc: "An attacker who obtains a bearer access token can present it to the resource server it was issued for. Because the audience of an access token is a realm (its realm URI) rather than an individual resource, a stolen token is usable for every resource within that realm that the agent is authorized to access, including after the legitimate client has discarded it.",
        response: [
            {
                id: "R8",
                name: "Audience and Sender Constraint",
                type: "Reduce",
                status: "existing",
                desc: "The access token audience is restricted to a single realm URI, and the specification describes sender-constrained tokens such as OAuth 2.0 Demonstrating Proof of Possession (DPoP) to bind a token to a client key. A resource server advertises the DPoP proof algorithms it supports and whether it requires DPoP-bound access tokens through its protected resource metadata.",
                owner: "Authorization Server (P5) issuing the token, with the Resource Server (P4) as verifier",
                remainingThreat: "An audience restriction does not stop an exfiltrated token from being replayed to the intended resource server. Only sender constraint limits use to the holder of the corresponding key, and it is not mandated.",
                nextAction: "Decide whether DPoP-bound access tokens are required or optional for LWS resource servers, and state the consequence for resource servers that do not support them.",
            },
            {
                id: "R9",
                name: "Short Token Lifetime",
                type: "Reduce",
                status: "existing",
                desc: "Authorization servers are recommended to issue access tokens with short lifetimes (300 seconds or less), limiting the window in which an exfiltrated token is usable.",
                owner: "Authorization Server (P5)",
                remainingThreat: "A short lifetime bounds but does not prevent replay during the validity window, and a stolen refresh path or a long-lived credential re-obtains fresh tokens.",
                nextAction: "Record the maximum acceptable token lifetime that a conforming resource server may assume when validating tokens.",
            },
        ],
        elements: ["P4", "P5", "C4", "F8", "F14"],
        taxonomyName: "STRIDE",
        taxonomyClass: "Tampering",
        likelihood: "Medium",
        impact: "High",
        severity: "High",
        riskBasis: "Access tokens are bearer tokens presented in an Authorization header; the Security Considerations state a stolen token is usable for every resource within the realm it is scoped to. Exposure persists for the token lifetime.",
        relatedThreats: ["T4"],
        relatedNote: "T4 concerns who may obtain a token; T5 concerns what a token can do once it is stolen. Both act on the token boundary between the Authorization Server and the Resource Server.",
    };

    window.ThreatModel.register(threat);
})();
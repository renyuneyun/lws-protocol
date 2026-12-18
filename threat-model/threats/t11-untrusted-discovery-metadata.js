(function () {
    var threat = {
        id: "T11",
        name: "Untrusted Discovery Metadata",
        desc: "A client learns the location of an authorization server from a response sent by a resource server that the client might not trust. A malicious resource server can supply a resource_metadata URL or a WWW-Authenticate challenge, including its realm, targeting an authorization server the client does not trust, causing the client to disclose its authentication credential, or can cause the client to obtain an access token for a different realm and then replay it.",
        response: [
            {
                id: "R15",
                name: "Validate Discovered Values and Token Audience Against the Requested URI and Realm",
                type: "Reduce",
                status: "existing",
                desc: "Before requesting an access token, a client MUST confirm that the resource_metadata URL has the same scheme and authority as the requested URI and that the resource value is identical to the requested URI. After receiving an access token, the client MUST verify that the aud claim includes the realm URI supplied in the 401 response. On its side, the authorization server MUST determine the realm URI and reject any token request whose resource parameter does not belong to a realm for which it issues access tokens. The resource parameter is REQUIRED and MUST be the requested URI that produced the 401 response.",
                owner: "Client (P3)",
                remainingThreat: "The checks bind the discovered metadata and the token audience to the server the client already chose to contact. A client that does not apply its own policy about which authorization servers to trust still discloses its credential to whatever server is discovered from a hostile resource server.",
                nextAction: "State what a client must do when its own trust policy and the discovered authorization server disagree, which the specification currently leaves to the client.",
            },
            {
                id: "R16",
                name: "Restrict Retrieval to Prevent Server-Side Request Forgery",
                type: "Reduce",
                status: "existing",
                desc: "Clients that retrieve resource_metadata or the issuer identifiers in a protected resource metadata document on behalf of other parties are warned about server-side request forgery, with precautions such as restricting retrieval to the https scheme and blocking requests to internal IP address ranges.",
                owner: "Client (P3), specifically server-side deployments",
                remainingThreat: "The precautions are described as examples rather than requirements, so a conforming client-hosted application can still be steered toward an internal endpoint.",
                nextAction: "Turn the SSRF precautions into requirements for clients that perform discovery on behalf of another party, or scope the guidance explicitly to server-side clients.",
            },
        ],
        elements: ["P3", "P2", "P4", "P5", "F3", "F5"],
        taxonomyName: "STRIDE",
        taxonomyClass: "Information Disclosure",
        likelihood: "Medium",
        impact: "High",
        severity: "High",
        riskBasis: "The client's mandatory comparison checks and token audience check constrain discovery to the server it already contacted, but a client without its own authorization-server trust policy still discloses its credential. Impact includes credential disclosure and cross-realm token replay.",
        relatedThreats: ["T1"],
        relatedNote: "T1 is a client tampering with the CID Document so that a malicious issuer is designated. T11 is the server-side mirror: the resource server supplies discovery metadata pointing at an untrusted authorization server. Different actor, same boundary.",
    };

    window.ThreatModel.register(threat);
})();
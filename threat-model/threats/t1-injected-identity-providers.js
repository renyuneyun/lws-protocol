(function () {
    var threat = {
        id: "T1",
        name: "Injected Identity Providers",
        desc: "The Client may tamper the User's CID Document, given it has right permissions. It may inject a malicious *issuer* itself controls, directly leading to user impersonation.",
        response: [
            {
                id: "R1",
                name: "Access Control Protection",
                type: "Reduce",
                status: "existing",
                desc: 'The User or Agent sets appropriate Access Control rules, permitting only trustworthy Clients in modifying the content of the CID Document. Care should be taken not to disallow *any* modifications from any Client. The power of this response depends on the Access Control model the Authorization Server supports.',
                owner: "Storage Controller (E3) and Authorization Server (P5)",
                remainingThreat: "A Client that is granted write access to the CID Document can still replace the issuers it designates. The residual exposure is bounded only by the granularity of the access control model, which this specification does not define.",
                nextAction: "State which access control models allow write access to the CID Document to be restricted to a subset of Clients, and add a conformance test for one of them.",
            },
            {
                id: "R2",
                name: "External CID Document",
                type: "Reduce",
                status: "proposed",
                desc: "Instead of having the CID Document as a Storage Resource, serve it as an external resource. This prevents the LWS Client from modifying the CID Document through the LWS protocol; the external service can use custom mechanisms to protect the CID Document. But this does not prevent the same LWS Client supporting other protocols to modify the CID Document.",
                owner: "User (E1) together with the CID Provider (C1)",
                remainingThreat: "The same Client may still reach the CID Document through a protocol other than LWS, and the external service's protection mechanism is outside the scope of this specification.",
                nextAction: "Describe in Security Considerations how a CID Document can be hosted outside an LWS Storage, and what the Client must do when it is.",
            },
        ],
        elements: ["P1", "C2", "C3", "C4"],
        taxonomyName: "STRIDE",
        taxonomyClass: "Spoofing",
        likelihood: "Medium",
        impact: "High",
        severity: "High",
        riskBasis: "A Client that holds write access to the CID Document can replace the designated issuers. Exposure tracks the access control model, which the specification leaves to the Authorization Server (R1). Impact is user impersonation.",
    };

    window.ThreatModel.register(threat);
})();
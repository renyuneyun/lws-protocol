(function () {
    var threat = {
        id: "T2",
        name: "Impersonation through Credentials",
        desc: "The LWS Client may impersonate the User by using the User's access credentials to access Storage Resources without the User's knowledge.",
        response: [
            {
                id: "R3",
                name: "Frontend-only Ephemeral Apps",
                type: "Reduce",
                status: "proposed",
                desc: "Requiring the Client to be an ephemeral app, whose whole lifecycle is in the browser, and does not store anything externally (apart from the Storage Resources). This circumvents the impersonation from the current Client.",
                owner: "Application Admin (E2) deploying the Client",
                remainingThreat: "A browser-based Client still holds the access token in memory for the lifetime of the page, so the Client can still act on the User's behalf while it is loaded. This reduces persistence, not the ability to impersonate during a session.",
                nextAction: "Specify what an LWS Client is required to do with a token on page unload, or record that token lifetime in the client is out of scope.",
            },
            {
                id: "R4",
                name: "Securely Manages Access Credentials",
                type: "Transfer",
                status: "proposed",
                transferReceiver: "The user agent (browser) that stores and scopes the credential",
                desc: "The User's access credentials are securely stored and managed in a location where only the corresponding Client can use (e.g. browser Cookie with `HttpOnly` and `SameSite=Strict`). This prohibits Client B from using the credentials issued to Client A.",
                owner: "User agent implementers, on behalf of the User (E1)",
                remainingThreat: "The transfer is only as strong as the user agent's origin and storage isolation. A user agent that shares storage across origins, or that is compromised, does not hold up its side.",
                nextAction: "Name the user agent isolation properties the Client relies on, so the receiver obligation is checkable rather than implied.",
            },
        ],
        elements: ["P3", "P4", "P5"],
        taxonomyName: "STRIDE",
        taxonomyClass: "Spoofing",
        likelihood: "Medium",
        impact: "High",
        severity: "High",
        riskBasis: "The model explicitly treats the Client as potentially untrusted; a Client already handling the User's credential can act with the User's authority. Impact is the User's whole accessible storage.",
    };

    window.ThreatModel.register(threat);
})();
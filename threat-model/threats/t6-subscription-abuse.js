(function () {
    var threat = {
        id: "T6",
        name: "Subscription Abuse and Notification Flooding",
        desc: "A subscriber, or an attacker who can reach a notification endpoint, creates subscriptions or drives delivery without rate limiting or endpoint verification. The model does not currently represent notifications as a distinct flow; they are treated here as a capability of the LWS Storage (C4) served by the Resource Server (P4).",
        response: [
            {
                id: "R10",
                name: "Rate Limiting and Endpoint Verification",
                type: "Reduce",
                status: "existing",
                desc: "Security Considerations suggest rate limiting and endpoint verification to prevent abuse of the subscription mechanism.",
                owner: "Resource Server (P4) operating the notification service",
                remainingThreat: "Rate limiting bounds the volume but not the targeting: a verified endpoint can still receive a high volume of legitimate notifications. Endpoint verification is described as suggested, not required.",
                nextAction: "Make endpoint verification a requirement for subscriptions whose endpoint is not same-origin with the subscriber's declared origin, or state why it remains optional.",
            },
        ],
        elements: ["P4", "C4"],
        taxonomyName: "STRIDE",
        taxonomyClass: "Denial of Service",
        likelihood: "Medium",
        impact: "Medium",
        severity: "Medium",
        riskBasis: "Rate limiting and endpoint verification are described as suggested, not required. Impact is bounded to the notification service and its quota, not to resource confidentiality.",
    };

    window.ThreatModel.register(threat);
})();
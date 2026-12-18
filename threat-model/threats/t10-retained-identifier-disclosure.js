(function () {
    var threat = {
        id: "T10",
        name: "Retained Identifier Discloses Original Container",
        desc: "A server that derives identifiers from the containment hierarchy and preserves the identifier of a moved resource leaves behind an identifier that continues to disclose the container in which the resource was originally created. Servers that treat identifiers as opaque do not make this disclosure, because their identifiers never encoded a position in the hierarchy.",
        response: [
            {
                id: "R14",
                name: "Opaque Identifiers",
                type: "Eliminate",
                status: "existing",
                desc: "The specification recommends that servers treat identifiers as opaque, which removes the encoded position entirely and therefore eliminates this disclosure for conforming servers.",
                owner: "Resource Server (P4) allocating identifiers",
                remainingThreat: "Servers are only recommended, not required, to use opaque identifiers. A server that derives identifiers from containment still discloses the original container after a move.",
                nextAction: "Close the open issue on how a storage describes its approach to allocating identifiers, and state whether hierarchy-derived identifiers are permitted at all.",
            },
        ],
        elements: ["P1", "C4"],
        taxonomyName: "Privacy",
        taxonomyClass: "Information Disclosure",
        likelihood: "Low",
        impact: "Low",
        severity: "Low",
        riskBasis: "Only servers that derive identifiers from the containment hierarchy and preserve them make the disclosure; opaque identifiers eliminate it. Impact is disclosure of the original container.",
        relatedThreats: ["T9"],
        relatedNote: "T9 discloses the destination of a move to third parties; T10 discloses the origin to anyone who reads the preserved identifier. Both depend on whether identifiers encode the containment hierarchy.",
    };

    window.ThreatModel.register(threat);
})();
(function () {
    var threatCategories = [
        {
            name: "Identity and Authorization Threats",
            id: "threat-model-identity-threats",
            threats: ["T1", "T2", "T3", "T4", "T5", "T11"],
        },
        {
            name: "Storage and Containment Threats",
            id: "threat-model-storage-threats",
            threats: ["T7", "T8", "T9", "T10"],
        },
        {
            name: "Notification Threats",
            id: "threat-model-notification-threats",
            threats: ["T6", "T12"],
        },
    ];

    window.ThreatModel.registerCategories(threatCategories);
})();
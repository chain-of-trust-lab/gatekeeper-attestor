package com.github.chainoftrustlab.attestor.gatekeeper;

import com.github.chainoftrustlab.attestor.core.attest.Progress;
import com.github.chainoftrustlab.attestor.core.domain.CredentialType;

public enum DeploymentAuthorizationCheck {
    INSTANCE;

    private static final CredentialType TYPE = CredentialType.IMAGE_PUBLISHED;

    public Progress.Verified run(Progress.RunFound found) {
        var started = found.started();
        var config = started.context().config();
        var run = found.run();

        var presentation = PresentationRequest.INSTANCE.run(started, TYPE, run);
        var rules = new PresentationRules(started.custodian().did(), config.organization(), run, config.repositoryUrl());
        var predecessor = rules.check(presentation, TYPE);
        System.out.printf("verified the %s %s: %s%n", TYPE.term(), predecessor.path("id").asText(),
                predecessor.at("/credentialSubject/artifact/location").asText());

        return new Progress.Verified(found, predecessor);
    }
}

package com.github.chainoftrustlab.attestor.gatekeeper;

import com.github.chainoftrustlab.attestor.core.attest.CredentialOffer;
import com.github.chainoftrustlab.attestor.core.attest.Progress;
import com.github.chainoftrustlab.attestor.core.attest.ProvenanceCredentials;
import com.github.chainoftrustlab.attestor.core.domain.CredentialType;
import java.time.Instant;

public enum DeploymentAuthorization {
    INSTANCE;

    public Progress.Issued run(Progress.Verified verified) {
        var found = verified.found();
        var started = found.started();
        var imagePublished = verified.predecessor();
        var artifact = imagePublished.at("/credentialSubject/artifact");
        System.out.printf("authorizing the deployment of %s (%s) to Production%n", artifact.path("id").asText(), artifact.path("digest").asText());
        var credential = ProvenanceCredentials.INSTANCE.deploymentAuthorized(started.self(), found.run(), imagePublished, Instant.now());

        return CredentialOffer.INSTANCE.run(started, CredentialType.DEPLOYMENT_AUTHORIZED, found.run(), credential);
    }
}

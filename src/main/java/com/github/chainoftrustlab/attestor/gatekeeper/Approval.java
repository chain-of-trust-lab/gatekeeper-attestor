package com.github.chainoftrustlab.attestor.gatekeeper;

import com.github.chainoftrustlab.attestor.core.attest.CredentialOffer;
import com.github.chainoftrustlab.attestor.core.attest.Progress;
import com.github.chainoftrustlab.attestor.core.attest.ProvenanceCredentials;
import com.github.chainoftrustlab.attestor.core.domain.CredentialType;
import java.time.Instant;

public enum Approval {
    INSTANCE;

    public Progress.Issued run(Progress.Verified verified) {
        var found = verified.found();
        var started = found.started();
        var imagePublished = verified.predecessor();
        var artifact = imagePublished.path("credentialSubject");
        System.out.printf("approving %s (%s) for Production%n", artifact.path("name").asText(), artifact.path("digest").asText());
        var credential = ProvenanceCredentials.INSTANCE.imageApproved(started.self(), found.run(), imagePublished, Instant.now());

        return CredentialOffer.INSTANCE.run(started, CredentialType.IMAGE_APPROVED, found.run(), credential);
    }
}

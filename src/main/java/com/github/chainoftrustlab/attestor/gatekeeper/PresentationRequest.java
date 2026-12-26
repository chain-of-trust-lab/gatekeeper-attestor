package com.github.chainoftrustlab.attestor.gatekeeper;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.github.chainoftrustlab.acapy.dto.PresExRecord;
import com.github.chainoftrustlab.attestor.core.attest.Progress;
import com.github.chainoftrustlab.attestor.core.domain.CredentialType;
import com.github.chainoftrustlab.attestor.core.domain.PipelineRun;
import com.github.chainoftrustlab.attestor.core.domain.Vocabulary;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static com.github.chainoftrustlab.acapy.support.Json.arr;
import static com.github.chainoftrustlab.acapy.support.Json.obj;

enum PresentationRequest {
    INSTANCE;

    private static final Set<String> ANSWERED = Set.of("presentation-received", "done", "abandoned");

    PresExRecord run(Progress.Started started, CredentialType type, PipelineRun run) {
        var agent = started.self().agent();
        var custodian = started.custodian();
        System.out.printf("requesting the %s of %s from the repository agent %s%n", type.term(), run.location(), custodian.did().sov());
        var presExId = agent.presentProof().sendRequest(request(custodian.connectionId(), type, run.location())).presExId();

        var record = new AtomicReference<PresExRecord>();
        var exchange = started.context().exchange();
        var answered = exchange.until("the repository agent to present the %s".formatted(type.term()), () -> {
            record.set(agent.presentProof().record(presExId));
            return ANSWERED.contains(record.get().state());
        });

        if (!answered) {
            agent.presentProof().delete(presExId);
            throw PresentationFail.ofNoPresentation(type.term(), run.location(), "no answer within %ds".formatted(exchange.timeoutSeconds()));
        }

        if (record.get().state().equals("abandoned")) {
            throw PresentationFail.ofNoPresentation(type.term(), run.location(), record.get().rejection());
        }

        return agent.presentProof().verifyPresentation(presExId);
    }

    /// the run's credential of this type, and the role credentials of its issuers. Every input descriptor has
    /// constraints.fields: ACA-Py 1.6.2 cannot answer one without, and repository-controller refuses it
    private static ObjectNode request(String connectionId, CredentialType type, String runId) {
        var provenance = obj(
                "id", "provenance",
                "schema", arr(obj("uri", type.schemaUri())),
                "constraints", obj("fields", arr(obj(
                        "path", arr("$.credentialSubject.pipeline.location"),
                        "filter", obj("type", "string", "const", runId)
                )))
        );
        var roles = obj(
                "id", "roles",
                "schema", arr(obj("uri", Vocabulary.ROLE_TYPE)),
                "constraints", obj("fields", arr(obj(
                        "path", arr("$.credentialSubject.role"),
                        "filter", obj("type", "string")
                )))
        );
        var definition = obj(
                "id", UUID.randomUUID().toString(),
                "format", obj("ldp_vp", obj("proof_type", arr(Vocabulary.PROOF_TYPE))),
                "input_descriptors", arr(provenance, roles)
        );

        return obj(
                "connection_id", connectionId,
                "auto_verify", false,
                "auto_remove", false,
                "comment", "%s of %s".formatted(type.term(), runId),
                "presentation_request", obj("dif", obj(
                        "options", obj("challenge", UUID.randomUUID().toString(), "domain", "attestor"),
                        "presentation_definition", definition
                ))
        );
    }
}

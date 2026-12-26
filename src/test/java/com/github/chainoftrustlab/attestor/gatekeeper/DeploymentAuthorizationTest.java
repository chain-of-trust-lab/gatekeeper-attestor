package com.github.chainoftrustlab.attestor.gatekeeper;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.github.chainoftrustlab.acapy.testing.Data;
import com.github.chainoftrustlab.acapy.testing.StubAcaPy.Reply;
import com.github.chainoftrustlab.attestor.core.attest.Progress;
import com.github.chainoftrustlab.attestor.core.config.Command;
import com.github.chainoftrustlab.attestor.core.testing.Examples;
import com.github.chainoftrustlab.attestor.core.testing.Stub;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static com.github.chainoftrustlab.acapy.support.Json.obj;
import static org.assertj.core.api.BDDAssertions.then;

@DisplayName("UT. DeploymentAuthorizationTest.")
class DeploymentAuthorizationTest {
    private final Stub stub = new Stub();
    private final DeploymentAuthorization target = DeploymentAuthorization.INSTANCE;

    @AfterEach
    void close() {
        stub.close();
    }

    @DisplayName("T1. GIVEN the checked Image published example, WHEN run, THEN offers the example Deployment authorized, linked by its digest")
    @Test
    void test1() {
        // given
        var signed = Examples.deploymentAuthorized();
        stub.on("gatekeeper", "POST", "/issue-credential-2.0/send-offer", Reply.ok("{\"cred_ex_id\": \"x1\"}"));
        stub.on("gatekeeper", "GET", "/issue-credential-2.0/records/x1", Reply.ok(obj("cred_ex_record", obj(
                "state", "done",
                "by_format", obj("cred_issue", obj("ld_proof", signed))
        )).toString()));
        var started = stub.started(Command.DEPLOYMENT_AUTHORIZED, "gatekeeper", Examples.GATEKEEPER, Examples.REPOSITORY_AGENT);
        var verified = new Progress.Verified(new Progress.RunFound(started, Examples.RUN), Examples.imagePublished());

        // when
        var actual = target.run(verified);

        // then
        then(actual.credential()).isEqualTo(signed);
        var offer = Data.parse(stub.call("gatekeeper", "POST", "/issue-credential-2.0/send-offer").body());
        var credential = offer.at("/filter/ld_proof/credential");
        then(unsigned(credential)).isEqualTo(unsigned(signed));
    }

    private static ObjectNode unsigned(JsonNode credential) {
        var copy = (ObjectNode) credential.deepCopy();
        copy.remove(List.of("id", "issuanceDate", "proof"));
        return copy;
    }
}

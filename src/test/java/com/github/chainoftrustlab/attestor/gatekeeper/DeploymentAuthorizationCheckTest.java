package com.github.chainoftrustlab.attestor.gatekeeper;

import com.github.chainoftrustlab.acapy.testing.StubAcaPy.Reply;
import com.github.chainoftrustlab.attestor.core.attest.Progress;
import com.github.chainoftrustlab.attestor.core.config.Command;
import com.github.chainoftrustlab.attestor.core.testing.Examples;
import com.github.chainoftrustlab.attestor.core.testing.Stub;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.BDDAssertions.catchThrowableOfType;
import static org.assertj.core.api.BDDAssertions.then;

@DisplayName("UT. DeploymentAuthorizationCheckTest.")
class DeploymentAuthorizationCheckTest {
    private static final String SEND_REQUEST = "/present-proof-2.0/send-request";
    private static final String RECORD = "/present-proof-2.0/records/p1";
    private static final String VERIFY = "/present-proof-2.0/records/p1/verify-presentation";

    private final Stub stub = new Stub();
    private final DeploymentAuthorizationCheck target = DeploymentAuthorizationCheck.INSTANCE;

    @AfterEach
    void close() {
        stub.close();
    }

    @DisplayName("T1. GIVEN the repository agent presents the run's Image published, WHEN run, THEN verifies it and returns it")
    @Test
    void test1() {
        // given
        var published = Examples.imagePublished();
        var presentation = Examples.presentation(published);
        requested();
        stub.on("gatekeeper", "GET", RECORD, Reply.ok("{\"pres_ex_id\": \"p1\", \"state\": \"presentation-received\"}"));
        stub.on("gatekeeper", "POST", VERIFY, Reply.ok(Examples.verifiedRecord(presentation, "true").toString()));

        // when
        var actual = target.run(found());

        // then
        then(actual.predecessor()).isEqualTo(published);
        then(actual.found().run()).isEqualTo(Examples.RUN);
    }

    @DisplayName("T2. GIVEN a presentation that ACA-Py did not verify, WHEN run, THEN fails on the rules")
    @Test
    void test2() {
        // given
        var presentation = Examples.presentation(Examples.imagePublished());
        requested();
        stub.on("gatekeeper", "GET", RECORD, Reply.ok("{\"pres_ex_id\": \"p1\", \"state\": \"presentation-received\"}"));
        stub.on("gatekeeper", "POST", VERIFY, Reply.ok(Examples.verifiedRecord(presentation, "false").toString()));

        // when
        var actual = catchThrowableOfType(PresentationFail.class, () -> target.run(found()));

        // then
        then(actual).hasMessageContaining("ACA-Py did not verify the presentation (verified: false)");
    }

    private void requested() {
        stub.on("gatekeeper", "POST", SEND_REQUEST, Reply.ok("{\"pres_ex_id\": \"p1\"}"));
    }

    private Progress.RunFound found() {
        var started = stub.started(Command.DEPLOYMENT_AUTHORIZED, "gatekeeper", Examples.GATEKEEPER, Examples.REPOSITORY_AGENT);
        return new Progress.RunFound(started, Examples.RUN);
    }
}

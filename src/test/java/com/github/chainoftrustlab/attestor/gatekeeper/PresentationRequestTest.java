package com.github.chainoftrustlab.attestor.gatekeeper;

import com.github.chainoftrustlab.acapy.support.Json;
import com.github.chainoftrustlab.acapy.testing.Data;
import com.github.chainoftrustlab.acapy.testing.StubAcaPy.Reply;
import com.github.chainoftrustlab.attestor.core.attest.Progress;
import com.github.chainoftrustlab.attestor.core.config.Command;
import com.github.chainoftrustlab.attestor.core.domain.CredentialType;
import com.github.chainoftrustlab.attestor.core.testing.Examples;
import com.github.chainoftrustlab.attestor.core.testing.Stub;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.BDDAssertions.catchThrowableOfType;
import static org.assertj.core.api.BDDAssertions.then;

@DisplayName("UT. PresentationRequestTest.")
class PresentationRequestTest {
    private static final CredentialType TYPE = CredentialType.IMAGE_PUBLISHED;
    private static final String SEND_REQUEST = "/present-proof-2.0/send-request";
    private static final String RECORD = "/present-proof-2.0/records/p1";
    private static final String VERIFY = "/present-proof-2.0/records/p1/verify-presentation";

    private final Stub stub = new Stub();
    private final PresentationRequest target = PresentationRequest.INSTANCE;

    @AfterEach
    void close() {
        stub.close();
    }

    @DisplayName("T1. WHEN run, THEN every input descriptor of the request has constraints.fields, which ACA-Py 1.6.2 needs to answer it")
    @Test
    void test1() {
        // given
        requested();
        stub.on("gatekeeper", "GET", RECORD, Reply.ok("{\"state\": \"abandoned\"}"));

        // when
        catchThrowableOfType(PresentationFail.class, () -> target.run(started(), TYPE, Examples.RUN));

        // then
        var request = Data.parse(stub.call("gatekeeper", "POST", SEND_REQUEST).body());
        var definition = request.at("/presentation_request/dif/presentation_definition");
        var descriptors = Json
                .each(definition.path("input_descriptors"))
                .toList();
        then(request.path("connection_id").asText()).isEqualTo("c1");
        then(request.path("auto_verify").asBoolean()).isFalse();
        then(definition.at("/format/ldp_vp/proof_type/0").asText()).isEqualTo("Ed25519Signature2018");
        then(descriptors).extracting(d -> d.path("id").asText()).containsExactly("provenance", "roles");
        then(descriptors).allSatisfy(d -> then(d.at("/constraints/fields").size()).isPositive());
        then(descriptors.getFirst().at("/schema/0/uri").asText())
                .isEqualTo("https://chain-of-trust-lab.github.io/contexts/provenance/v1#ImagePublished");
        then(descriptors.getFirst().at("/constraints/fields/0/filter/const").asText()).isEqualTo(Examples.RUN.location());
    }

    @DisplayName("T2. GIVEN repository-controller refuses to present, WHEN run, THEN fails with its reason")
    @Test
    void test2() {
        // given
        requested();
        stub.on("gatekeeper", "GET", RECORD, Reply.ok("{\"state\": \"abandoned\", \"error_msg\": \"the verifier's roles [] may not receive it\"}"));

        // when
        var actual = catchThrowableOfType(PresentationFail.class, () -> target.run(started(), TYPE, Examples.RUN));

        // then
        var expected = PresentationFail.ofNoPresentation("ImagePublished", Examples.RUN.location(), "the verifier's roles [] may not receive it");
        then(actual).hasMessage(expected.getMessage());
        then(stub.calls("gatekeeper", "POST", VERIFY)).isEmpty();
    }

    @DisplayName("T3. GIVEN no answer, WHEN run, THEN removes the request and fails after the timeout")
    @Test
    void test3() {
        // given
        requested();
        stub.on("gatekeeper", "GET", RECORD, Reply.ok("{\"state\": \"request-sent\"}"));
        stub.on("gatekeeper", "DELETE", RECORD, Reply.ok("{}"));

        // when
        var actual = catchThrowableOfType(PresentationFail.class, () -> target.run(started(), TYPE, Examples.RUN));

        // then
        var expected = PresentationFail.ofNoPresentation("ImagePublished", Examples.RUN.location(), "no answer within 180s");
        then(actual).hasMessage(expected.getMessage());
        then(stub.calls("gatekeeper", "DELETE", RECORD)).hasSize(1);
    }

    @DisplayName("T4. GIVEN the repository agent presents, WHEN run, THEN returns the record ACA-Py verified")
    @Test
    void test4() {
        // given
        var presentation = Examples.presentation(Examples.imagePublished());
        requested();
        stub.on("gatekeeper", "GET", RECORD, Reply.ok("{\"pres_ex_id\": \"p1\", \"state\": \"presentation-received\"}"));
        stub.on("gatekeeper", "POST", VERIFY, Reply.ok(Examples.verifiedRecord(presentation, "true").toString()));

        // when
        var actual = target.run(started(), CredentialType.IMAGE_PUBLISHED, Examples.RUN);

        // then
        then(actual.verified()).isEqualTo("true");
        then(actual.presentation()).isEqualTo(presentation);
    }

    private void requested() {
        stub.on("gatekeeper", "POST", SEND_REQUEST, Reply.ok("{\"pres_ex_id\": \"p1\"}"));
    }

    private Progress.Started started() {
        return stub.started(Command.DEPLOYMENT_AUTHORIZED, "gatekeeper", Examples.GATEKEEPER, Examples.REPOSITORY_AGENT);
    }
}

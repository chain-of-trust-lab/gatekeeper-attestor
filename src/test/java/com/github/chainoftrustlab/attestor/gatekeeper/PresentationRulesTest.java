package com.github.chainoftrustlab.attestor.gatekeeper;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.github.chainoftrustlab.acapy.dto.PresExRecord;
import com.github.chainoftrustlab.acapy.support.Json;
import com.github.chainoftrustlab.attestor.core.attest.Custodian;
import com.github.chainoftrustlab.attestor.core.domain.CredentialType;
import com.github.chainoftrustlab.attestor.core.domain.PipelineRun;
import com.github.chainoftrustlab.attestor.core.testing.Examples;
import java.util.List;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static com.github.chainoftrustlab.attestor.core.testing.Examples.CREDENTIAL_AT;
import static com.github.chainoftrustlab.attestor.core.testing.Examples.CUSTODIAN_ROLE_AT;
import static com.github.chainoftrustlab.attestor.core.testing.Examples.ORGANIZATION_ROLE_AT;
import static com.github.chainoftrustlab.attestor.core.testing.Examples.REPOSITORY_ROLE_AT;
import static org.assertj.core.api.BDDAssertions.catchThrowableOfType;
import static org.assertj.core.api.BDDAssertions.then;

@DisplayName("UT. PresentationRulesTest.")
class PresentationRulesTest {
    private static final CredentialType TYPE = CredentialType.IMAGE_PUBLISHED;
    private static final String ISSUER = "did:sov:V5DGpzpvif9S9ur4R5HtD6";
    private static final String OTHER = "did:sov:Other111111111111111111";
    private static final String OTHER_REPOSITORY = "https://github.com/chain-of-trust-lab/app-peer";

    private static final String NO_CUSTODIAN = """
            the presentation holds no ReleaseCustodian role credential from %s for the repository agent %s \
            with scope %s""".formatted(Examples.ORGANIZATION, Examples.REPOSITORY_AGENT.sov(), Examples.REPOSITORY_URL);
    private static final String NO_ORGANIZATION_ROLE = """
            the presentation holds no Publisher role credential from the organization %s for %s \
            without scope""".formatted(Examples.ORGANIZATION, ISSUER);
    private static final String NO_REPOSITORY_ROLE = """
            the presentation holds no Publisher role credential from the repository agent %s for %s \
            with scope %s""".formatted(Examples.REPOSITORY_AGENT.sov(), ISSUER, Examples.REPOSITORY_URL);

    private final PresentationRules target = new PresentationRules(
            Examples.REPOSITORY_AGENT,
            Examples.ORGANIZATION,
            Examples.RUN,
            Examples.REPOSITORY_URL
    );

    @DisplayName("T1. GIVEN the example presentation, WHEN check, THEN returns its Image published credential")
    @Test
    void test1() {
        // given
        var published = Examples.imagePublished();
        var record = record(Examples.presentation(published), "true");

        // when
        var actual = target.check(record, TYPE);

        // then
        then(actual).isEqualTo(published);
    }

    @DisplayName("T2. WHEN check a presentation that breaks a rule, THEN fails with the problem")
    @ParameterizedTest(name = "{displayName}. {index}. {0}")
    @MethodSource
    void test2(String name, Consumer<ObjectNode> change, String verified, String expected) {
        // given
        var vp = Examples.presentation(Examples.imagePublished());
        change.accept(vp);

        // when
        var actual = catchThrowableOfType(PresentationFail.class, () -> target.check(record(vp, verified), TYPE));

        // then
        then(actual).hasMessage(PresentationFail.ofPresentationRejected(TYPE.term(), List.of(expected)).getMessage());
    }

    private static Stream<Arguments> test2() {
        Consumer<ObjectNode> same = _ -> {};
        var otherRun = new PipelineRun(Examples.REPOSITORY_URL, ".github/workflows/pipeline.yml",
                Examples.RUN.workflowDigest(), "19482736105", "2");
        var otherDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
        var otherSigner = "%s#key-1".formatted(OTHER);
        var subject = "/credentialSubject";

        return Stream.of(
                Arguments.of("ACA-Py did not verify it", same, "false",
                        "ACA-Py did not verify the presentation (verified: false)"),
                Arguments.of("signed by another agent than the repository agent", set("/proof", "verificationMethod", otherSigner), "true",
                        "the presentation is signed by %s, not by the repository agent %s".formatted(OTHER, Examples.REPOSITORY_AGENT.sov())),
                Arguments.of("a credential of another run", set(CREDENTIAL_AT + subject, "pipeline", otherRun.json(TYPE)), "true",
                        "the credential names another pipeline run: %s, this run is %s".formatted(otherRun.location(), Examples.RUN.location())),
                Arguments.of("the step of another type", set(CREDENTIAL_AT + subject, "name", "Image tested"), "true",
                        "the credential is the step Image tested, not Image published"),
                Arguments.of("the job of another step", set(CREDENTIAL_AT + subject + "/pipeline/job", "id", "test_image"), "true",
                        "the credential was issued by the job test_image, not by publish_image"),
                Arguments.of("signed by another agent than its issuer", set(CREDENTIAL_AT + "/proof", "verificationMethod", otherSigner), "true",
                        "the credential is signed by %s, not by its issuer %s".formatted(OTHER, ISSUER)),
                Arguments.of("published somewhere else than its digest", set(CREDENTIAL_AT + subject + "/artifact", "digest", otherDigest), "true",
                        "the location %s is not the image by its digest, ghcr.io/chain-of-trust-lab/rest-api@%s"
                                .formatted(Examples.imagePublished().at("/credentialSubject/artifact/location").asText(), otherDigest)),

                Arguments.of("no Release Custodian credential", remove(1), "true", NO_CUSTODIAN),
                Arguments.of("custodian from another organization", set(CUSTODIAN_ROLE_AT, "issuer", OTHER), "true", NO_CUSTODIAN),
                Arguments.of("custodian for another repository", set(CUSTODIAN_ROLE_AT + subject, "scope", OTHER_REPOSITORY), "true",
                        NO_CUSTODIAN),
                Arguments.of("custodian of another agent", set(CUSTODIAN_ROLE_AT + subject, "id", OTHER), "true", NO_CUSTODIAN),

                Arguments.of("no role credential from the organization", remove(2), "true", NO_ORGANIZATION_ROLE),
                Arguments.of("organization's role from another organization", set(ORGANIZATION_ROLE_AT, "issuer", OTHER), "true",
                        NO_ORGANIZATION_ROLE),
                Arguments.of("organization's role signed by someone else", set(ORGANIZATION_ROLE_AT + "/proof", "verificationMethod", otherSigner),
                        "true", NO_ORGANIZATION_ROLE),
                Arguments.of("organization's role of another holder", set(ORGANIZATION_ROLE_AT + subject, "id", OTHER), "true",
                        NO_ORGANIZATION_ROLE),
                Arguments.of("organization's role is another role", set(ORGANIZATION_ROLE_AT + subject, "role", "Builder"), "true",
                        NO_ORGANIZATION_ROLE),
                Arguments.of("organization's role names a repository", set(ORGANIZATION_ROLE_AT + subject, "scope", Examples.REPOSITORY_URL), "true",
                        NO_ORGANIZATION_ROLE),

                Arguments.of("no role credential from the repository", remove(3), "true", NO_REPOSITORY_ROLE),
                Arguments.of("repository's role from another issuer", set(REPOSITORY_ROLE_AT, "issuer", OTHER), "true", NO_REPOSITORY_ROLE),
                Arguments.of("repository's role signed by someone else", set(REPOSITORY_ROLE_AT + "/proof", "verificationMethod", otherSigner),
                        "true", NO_REPOSITORY_ROLE),
                Arguments.of("repository's role is another role", set(REPOSITORY_ROLE_AT + subject, "role", "Builder"), "true", NO_REPOSITORY_ROLE),
                Arguments.of("repository's role for another repository", set(REPOSITORY_ROLE_AT + subject, "scope", OTHER_REPOSITORY),
                        "true", NO_REPOSITORY_ROLE)
        );
    }

    @DisplayName("T3. GIVEN a presentation without the Image published credential, WHEN check, THEN fails before reading it")
    @Test
    void test3() {
        // given
        var vp = Examples.presentation(Examples.imagePublished());
        ((ArrayNode) vp.path("verifiableCredential")).remove(0);

        // when
        var actual = catchThrowableOfType(PresentationFail.class, () -> target.check(record(vp, "true"), TYPE));

        // then
        var problems = List.of("expected one ImagePublished, got 0 provenance credentials");
        var expected = PresentationFail.ofPresentationRejected(TYPE.term(), problems);
        then(actual).hasMessage(expected.getMessage());
    }

    @DisplayName("T4. GIVEN a presentation without its whole Chain of Authority, WHEN check, THEN fails naming every missing credential")
    @Test
    void test4() {
        // given
        var vp = Examples.presentationOf(Examples.imagePublished(), Examples.publisherRoleFromOrganization());

        // when
        var actual = catchThrowableOfType(PresentationFail.class, () -> target.check(record(vp, "true"), TYPE));

        // then
        then(actual).hasMessage(PresentationFail.ofPresentationRejected(TYPE.term(), List.of(NO_CUSTODIAN, NO_REPOSITORY_ROLE)).getMessage());
    }

    private static Consumer<ObjectNode> set(String pointer, String field, Object value) {
        return node -> {
            var parent = (ObjectNode) node.at(pointer);
            parent.set(field, Json.MAPPER.valueToTree(value));
        };
    }

    private static Consumer<ObjectNode> remove(int credential) {
        return node -> ((ArrayNode) node.path("verifiableCredential")).remove(credential);
    }

    private static PresExRecord record(ObjectNode presentation, String verified) {
        return Json.MAPPER.convertValue(Examples.verifiedRecord(presentation, verified), PresExRecord.class);
    }
}

package com.github.chainoftrustlab.attestor.gatekeeper;

import com.fasterxml.jackson.databind.JsonNode;
import com.github.chainoftrustlab.acapy.Did;
import com.github.chainoftrustlab.acapy.dto.PresExRecord;
import com.github.chainoftrustlab.acapy.support.Json;
import com.github.chainoftrustlab.attestor.core.domain.CredentialType;
import com.github.chainoftrustlab.attestor.core.domain.PipelineRun;
import com.github.chainoftrustlab.attestor.core.domain.Role;
import com.github.chainoftrustlab.attestor.core.domain.Vocabulary;
import java.util.List;

record PresentationRules(Did custodian, String organization, PipelineRun run, String repository) {
    private static final String SIGNER_SEPARATOR = "#";
    private static final String TAG = ":[A-Za-z0-9_.-]+$";
    private static final String IMAGE = "Image";
    private static final String NO_SCOPE = "";

    private static final String NOT_VERIFIED = "ACA-Py did not verify the presentation (verified: %s)";
    private static final String NOT_FROM_CUSTODIAN = "the presentation is signed by %s, not by the repository agent %s";
    private static final String NOT_ONE = "expected one %s, got %d provenance credentials";

    private static final String NOT_OF_TYPE = "the credential is not a %s: %s";
    private static final String OTHER_RUN = "the credential names another pipeline run: %s, this run is %s";
    private static final String OTHER_ARTIFACT = "the credential is about a %s, not a %s";
    private static final String OTHER_STEP = "the credential is the step %s, not %s";
    private static final String OTHER_JOB = "the credential was issued by the job %s, not by %s";
    private static final String NOT_FROM_ISSUER = "the credential is signed by %s, not by its issuer %s";
    private static final String NO_CUSTODIAN = "the presentation holds no %s role credential from %s for the repository agent %s with scope %s";
    private static final String NO_ORGANIZATION_ROLE = "the presentation holds no %s role credential from the organization %s for %s without scope";
    private static final String NO_REPOSITORY_ROLE = "the presentation holds no %s role credential from the repository agent %s for %s with scope %s";
    private static final String NOT_BY_DIGEST = "the location %s is not the image by its digest, %s";

    JsonNode check(PresExRecord record, CredentialType type) {
        var presentation = record.presentation();
        var credentials = Json.flat(presentation.path("verifiableCredential"));
        var provenance = ofType(credentials, Vocabulary.PROVENANCE_CREDENTIAL);
        var roles = ofType(credentials, Vocabulary.ROLE_CREDENTIAL);

        var presentationSigner = signer(presentation);
        new Check()
                .that(record.verified().equals("true"), NOT_VERIFIED.formatted(record.verified()))
                .that(presentationSigner.equals(custodian.sov()), NOT_FROM_CUSTODIAN.formatted(presentationSigner, custodian.sov()))
                .that(provenance.size() == 1, NOT_ONE.formatted(type.term(), provenance.size()))
                .orFail(type.term());

        var credential = provenance.getFirst();
        var types = Json.texts(credential.path("type"));
        var subject = credential.path("credentialSubject");
        var pipeline = subject.path("pipeline");
        var artifact = subject.path("artifact");
        var artifactType = artifact.path("type").asText();
        var step = subject.path("name").asText();
        var job = pipeline.at("/job/id").asText();
        var issuer = Json.idOf(credential.path("issuer"));
        var credentialSigner = signer(credential);
        var role = type.role().term();
        var custodianRole = Role.RELEASE_CUSTODIAN.term();
        var hasCustodian = holds(roles, organization, custodian.sov(), custodianRole, repository);
        var hasOrganizationRole = holds(roles, organization, issuer, role, NO_SCOPE);
        var hasRepositoryRole = holds(roles, custodian.sov(), issuer, role, repository);
        var location = artifact.path("location").asText();
        var image = artifact.path("id").asText().replaceFirst(TAG, "");
        var byDigest = "%s@%s".formatted(image, artifact.path("digest").asText());

        new Check()
                .that(types.contains(type.term()), NOT_OF_TYPE.formatted(type.term(), types))
                .that(run.sameRunAs(pipeline), OTHER_RUN.formatted(pipeline.path("location").asText(), run.location()))
                .that(artifactType.equals(IMAGE), OTHER_ARTIFACT.formatted(artifactType, IMAGE))
                .that(step.equals(type.label()), OTHER_STEP.formatted(step, type.label()))
                .that(job.equals(type.jobId()), OTHER_JOB.formatted(job, type.jobId()))
                .that(credentialSigner.equals(issuer), NOT_FROM_ISSUER.formatted(credentialSigner, issuer))
                .that(hasCustodian, NO_CUSTODIAN.formatted(custodianRole, organization, custodian.sov(), repository))
                .that(hasOrganizationRole, NO_ORGANIZATION_ROLE.formatted(role, organization, issuer))
                .that(hasRepositoryRole, NO_REPOSITORY_ROLE.formatted(role, custodian.sov(), issuer, repository))
                .that(location.equals(byDigest), NOT_BY_DIGEST.formatted(location, byDigest))
                .orFail(type.term());

        return credential;
    }

    private static boolean holds(List<JsonNode> roles, String issuer, String holder, String role, String scope) {
        return roles
                .stream()
                .anyMatch(credential -> {
                    var subject = credential.path("credentialSubject");
                    return Json.idOf(credential.path("issuer")).equals(issuer)
                            && signer(credential).equals(issuer)
                            && subject.path("id").asText().equals(holder)
                            && subject.path("role").asText().equals(role)
                            && subject.path("scope").asText().equals(scope);
                });
    }

    private static List<JsonNode> ofType(List<JsonNode> credentials, String type) {
        return credentials
                .stream()
                .filter(c -> Json.texts(c.path("type")).contains(type))
                .toList();
    }

    private static String signer(JsonNode signed) {
        var proof = Json.flat(signed.path("proof"));
        if (proof.isEmpty()) return "";

        return proof
                .getFirst()
                .path("verificationMethod")
                .asText()
                .split(SIGNER_SEPARATOR, 2)[0];
    }
}

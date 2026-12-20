package com.github.chainoftrustlab.attestor.gatekeeper;

import java.util.List;

public final class PresentationFail extends RuntimeException {
    private static final String USAGE = """
            usage:
              java -jar attestor.jar source-committed --agent <name> --agents-domain <domain> \
            --repository <owner/repo> --run <run id> --commit <sha>
              java -jar attestor.jar approve --agent <name> --agents-domain <domain> \
            --repository <owner/repo> --run <run id> --organization <did:sov:...>
            with the agent's admin API key on stdin, and a GitHub token that can read the repository in GH_TOKEN
            """;
    private static final String MISSING_ADMIN_KEY = "expected the agent's admin API key on stdin\n%s";
    private static final String MISSING_GITHUB_TOKEN = "set GH_TOKEN to a GitHub token that can read the repository (gh auth token)";
    private static final String INVALID_OPTION = "%s '%s' is not %s";

    private static final String INTERRUPTED = "interrupted";
    private static final String NOT_JSON = "expected JSON, got: %s";
    private static final String CALL_FAILED = "%s: %s failed (%d): %s";
    private static final String UNREACHABLE = "%s: %s did not reach the server: %s";
    private static final String TIMEOUT = "timed out after %ds waiting for %s";

    private static final String NO_PUBLIC_DID = "%s has no public DID";
    private static final String NO_REPOSITORY_CONNECTION = """
            %s has no active connection to the repository agent that shows its public DID \
            (run ./create.sh 04.bootstrap in network)""";

    private static final String RUN_OF_ANOTHER_COMMIT = "run %s builds %s, not the commit %s";
    private static final String RUN_FINISHED = "run %s has already finished (%s): it no longer waits for a credential";
    private static final String NOT_UTF8 = "%s is not UTF-8 text";

    private static final String NOT_CANONICAL = "cannot canonicalize %s: only strings, integers, booleans and null are expected";
    private static final String NO_PRESENTATION = "the repository agent did not present the %s of run %s: %s";
    private static final String PRESENTATION_REJECTED = "rejected the presentation of the %s:\n%s";
    private static final String OFFER_REJECTED = "the repository agent rejected the %s: %s";

    private PresentationFail(String message) {
        super(message);
    }

    public static PresentationFail ofUsage() {
        return new PresentationFail(USAGE);
    }

    public static PresentationFail ofMissingAdminKey() {
        return new PresentationFail(MISSING_ADMIN_KEY.formatted(USAGE));
    }

    public static PresentationFail ofMissingGitHubToken() {
        return new PresentationFail(MISSING_GITHUB_TOKEN);
    }

    public static PresentationFail ofInvalidOption(String option, String value, String expected) {
        return new PresentationFail(INVALID_OPTION.formatted(option, value, expected));
    }

    public static PresentationFail ofInterrupted() {
        return new PresentationFail(INTERRUPTED);
    }

    public static PresentationFail ofNotJson(String body) {
        return new PresentationFail(NOT_JSON.formatted(body));
    }

    public static PresentationFail ofCallFailed(String api, String call, int status, String body) {
        return new PresentationFail(CALL_FAILED.formatted(api, call, status, body));
    }

    public static PresentationFail ofUnreachable(String api, String call, String reason) {
        return new PresentationFail(UNREACHABLE.formatted(api, call, reason));
    }

    public static PresentationFail ofTimeout(int seconds, String what) {
        return new PresentationFail(TIMEOUT.formatted(seconds, what));
    }

    public static PresentationFail ofNoPublicDid(String agent) {
        return new PresentationFail(NO_PUBLIC_DID.formatted(agent));
    }

    public static PresentationFail ofNoRepositoryConnection(String agent) {
        return new PresentationFail(NO_REPOSITORY_CONNECTION.formatted(agent));
    }

    public static PresentationFail ofRunOfAnotherCommit(String run, String headSha, String commit) {
        return new PresentationFail(RUN_OF_ANOTHER_COMMIT.formatted(run, headSha, commit));
    }

    public static PresentationFail ofRunFinished(String run, String conclusion) {
        return new PresentationFail(RUN_FINISHED.formatted(run, conclusion));
    }

    public static PresentationFail ofNotUtf8(String what) {
        return new PresentationFail(NOT_UTF8.formatted(what));
    }

    public static PresentationFail ofNotCanonical(String value) {
        return new PresentationFail(NOT_CANONICAL.formatted(value));
    }

    public static PresentationFail ofNoPresentation(String type, String run, String reason) {
        return new PresentationFail(NO_PRESENTATION.formatted(type, run, reason));
    }

    public static PresentationFail ofPresentationRejected(String type, List<String> problems) {
        return new PresentationFail(PRESENTATION_REJECTED.formatted(type, String.join("\n", problems)));
    }

    public static PresentationFail ofOfferRejected(String type, String reason) {
        return new PresentationFail(OFFER_REJECTED.formatted(type, reason));
    }
}

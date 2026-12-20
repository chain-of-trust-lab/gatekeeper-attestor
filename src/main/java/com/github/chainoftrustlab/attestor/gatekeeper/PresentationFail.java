package com.github.chainoftrustlab.attestor.gatekeeper;

import java.util.List;

public final class PresentationFail extends RuntimeException {
    private static final String NO_PRESENTATION = "the repository agent did not present the %s of run %s: %s";
    private static final String PRESENTATION_REJECTED = "rejected the presentation of the %s:\n%s";

    private PresentationFail(String message) {
        super(message);
    }

    public static PresentationFail ofNoPresentation(String type, String run, String reason) {
        return new PresentationFail(NO_PRESENTATION.formatted(type, run, reason));
    }

    public static PresentationFail ofPresentationRejected(String type, List<String> problems) {
        return new PresentationFail(PRESENTATION_REJECTED.formatted(type, String.join("\n", problems)));
    }
}

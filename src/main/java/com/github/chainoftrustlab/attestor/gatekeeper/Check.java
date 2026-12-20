package com.github.chainoftrustlab.attestor.gatekeeper;

import java.util.ArrayList;
import java.util.List;

public final class Check {
    private final List<String> problems = new ArrayList<>();

    public Check that(boolean condition, String problem) {
        if (!condition) problems.add(problem);
        return this;
    }

    public List<String> problems() {
        return List.copyOf(problems);
    }

    public void orFail(String type) {
        if (!problems.isEmpty()) {
            throw PresentationFail.ofPresentationRejected(type, problems);
        }
    }
}

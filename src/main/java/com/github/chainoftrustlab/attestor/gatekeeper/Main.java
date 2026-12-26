package com.github.chainoftrustlab.attestor.gatekeeper;

import com.github.chainoftrustlab.acapy.AcaPyFail;
import com.github.chainoftrustlab.acapy.support.Wait;
import com.github.chainoftrustlab.attestor.core.attest.Context;
import com.github.chainoftrustlab.attestor.core.attest.Progress;
import com.github.chainoftrustlab.attestor.core.attest.RunLookup;
import com.github.chainoftrustlab.attestor.core.attest.Startup;
import com.github.chainoftrustlab.attestor.core.config.Command;
import com.github.chainoftrustlab.attestor.core.config.Config;
import com.github.chainoftrustlab.attestor.core.support.Fail;
import java.util.function.Function;

public final class Main {
    private Main() {}

    static void main(String[] args) {
        try {
            run(Config.read(Command.DEPLOYMENT_AUTHORIZED, args, System.in, System.getenv()), Wait.Time.SYSTEM);
        } catch (Fail | PresentationFail | AcaPyFail e) {
            System.err.printf("ERROR: %s%n", e.getMessage());
            System.exit(1);
        }
    }

    static Progress.Issued run(Config config, Wait.Time time) {
        Function<Config, Context> start = c -> Context.of(c, time);
        return start
                .andThen(Startup.INSTANCE::run)
                .andThen(RunLookup.INSTANCE::run)
                .andThen(DeploymentAuthorizationCheck.INSTANCE::run)
                .andThen(DeploymentAuthorization.INSTANCE::run)
                .apply(config);
    }
}

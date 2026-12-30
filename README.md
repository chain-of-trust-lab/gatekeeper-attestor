# gatekeeper-attestor

gatekeeper-attestor issues Deployment authorized for the Gatekeeper. It is part of the master thesis "Enhancing Software Supply
Chain Security Through Verifiable Identity Chains and Impersonation Prevention" at TU Berlin. This is a proof of
concept, not production.

Deployment authorized authorizes the deployment of the run's image to Production, after the Gatekeeper checks the run's
Image published. The Delivery Pipeline of [app-verified](https://github.com/chain-of-trust-lab/app-verified) and
[app-peer](https://github.com/chain-of-trust-lab/app-peer) waits for it in Authorize deployment by gatekeeper, for up to 5 minutes.
gatekeeper-attestor offers the credential to the repository agent and waits for its decision: the agent's
[repository-controller](https://github.com/chain-of-trust-lab/repository-controller) decides whether to accept it. The
credentials follow [provenance/v1](https://chain-of-trust-lab.github.io/contexts/provenance/v1).

## What it checks

gatekeeper-attestor asks the repository agent for the run's Image published credential. repository-controller shows that
credential to the Gatekeeper only while it is the run's last credential. Before it issues the credential, it checks the following:

1. ACA-Py verified the presentation, and the repository agent signed it.
2. The presentation holds exactly one Image published credential. That credential is of this run, is about an
   `Image` and is the step Image published, issued by the job `publish_image`.
3. The credential's issuer signed it.
4. The presentation holds the Chain of Authority behind that issuer. Each of these role credentials is signed by its
   issuer:
   - the repository agent's Release Custodian credential from `--organization`, with the repository as its scope;
   - the issuer's Publisher role credential from `--organization`, without scope;
   - the issuer's Publisher role credential from the repository agent, with the repository as its scope.
5. The credential's location is the image by its digest.

Deployment authorized names the same image. It links to Image published by that credential's id and its RFC 8785 digest, also
called the JCS digest.

## Usage

It reads the agent's admin API key from stdin and a GitHub token that can read the repository from `GH_TOKEN`, so
neither shows up in a process list, and it never prints either of them.

```shell
GH_TOKEN=$(gh auth token) java -jar gatekeeper-attestor.jar --agent gatekeeper.verified --agents-domain goyes.info \
    --repository chain-of-trust-lab/app-verified --run <run id> --organization <did:sov:...> < <file with the admin API key>
```

`--agent` is the agent's name, its DNS name without the agents domain: each target app with agents has its own
Gatekeeper agent, `gatekeeper.verified` for app-verified and `gatekeeper.peer` for app-peer. The tool calls the agent's
admin API at `http://<agent>.<agents domain>`, so `--agent gatekeeper.verified --agents-domain goyes.info` reaches
`http://gatekeeper.verified.goyes.info`. `--agent` and `--repository` are separate on purpose: the evaluation points one
target app's Gatekeeper at another target app's repository as an attack.

A failure ends with `ERROR: <what to do>` and exit code 1.

## Build and release

`./gradlew test fatJar` builds `build/libs/gatekeeper-attestor.jar` with Java 25. The same commit always gives the same
bytes. The build reads [attestor-core](https://github.com/chain-of-trust-lab/attestor-core) and
[acapy-client](https://github.com/chain-of-trust-lab/acapy-client) from GitHub Packages, which needs a token even to
read a public package: set `gpr.user` and `gpr.token` in `~/.gradle/gradle.properties`, or `GITHUB_ACTOR` and
`GITHUB_TOKEN`.

To make a release, push a tag `vX.Y.Z`. The release workflow then tests and builds the jar, and publishes it with its
sha256.

## License

[Apache License 2.0](LICENSE)

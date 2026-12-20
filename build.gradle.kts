plugins {
    application
}

group = "com.github.chain-of-trust-lab"
description = "Issues Image approved for the Gatekeeper, after checking the run's Image published"

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(25)
        vendor = JvmVendorSpec.ADOPTIUM
    }
}

dependencyLocking {
    lockAllConfigurations()
    lockMode = LockMode.STRICT
}

repositories {
    mavenCentral()
    // our packages come only from GitHub Packages: Maven Central is never asked for them
    exclusiveContent {
        forRepositories(
            *listOf("attestor-core", "acapy-client").map { name ->
                maven("https://maven.pkg.github.com/chain-of-trust-lab/$name") {
                    credentials {
                        username = providers.gradleProperty("gpr.user").orNull ?: System.getenv("GITHUB_ACTOR")
                        password = providers.gradleProperty("gpr.token").orNull ?: System.getenv("GITHUB_TOKEN")
                    }
                }
            }.toTypedArray()
        )
        filter {
            includeGroup("com.github.chain-of-trust-lab")
        }
    }
}

dependencies {
    implementation("com.github.chain-of-trust-lab:attestor-core:0.1.0")
    testImplementation(testFixtures("com.github.chain-of-trust-lab:attestor-core:0.1.0"))
    testImplementation(platform("org.junit:junit-bom:6.1.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("org.assertj:assertj-core:3.27.7")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

application {
    mainClass = "com.github.chainoftrustlab.attestor.gatekeeper.Main"
}

tasks.withType<Test> {
    useJUnitPlatform()
    systemProperty("jdk.net.hosts.file", layout.projectDirectory.file("src/test/resources/hosts").asFile.path)
}

tasks.register<Jar>("fatJar") {
    group = "build"
    description = "Builds build/libs/gatekeeper-attestor.jar with its dependencies inside"
    archiveFileName = "gatekeeper-attestor.jar"
    manifest {
        attributes(
            "Main-Class" to application.mainClass,
            "Multi-Release" to "true", // jackson ships classes for newer Java versions under META-INF/versions
        )
    }
    from(sourceSets.main.map { it.output })
    dependsOn(configurations.runtimeClasspath)
    from(configurations.runtimeClasspath.map { classpath -> classpath.map { zipTree(it) } }) {
        exclude(
            "META-INF/MANIFEST.MF",
            "META-INF/*.SF",
            "META-INF/*.DSA",
            "META-INF/*.RSA",
            "module-info.class",
            "META-INF/versions/*/module-info.class"
        )
    }
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
}

tasks.withType<AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}

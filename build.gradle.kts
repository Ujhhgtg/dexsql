import org.gradle.api.publish.PublishingExtension

plugins {
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.serialization) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.maven.publish) apply false
    alias(libs.plugins.spotless)
}

spotless {
    kotlin {
        target("*/src/**/*.kt", "buildSrc/src/**/*.kt")
        ktfmt().kotlinlangStyle()
    }
    kotlinGradle {
        target("*.gradle.kts", "*/*.gradle.kts")
        ktfmt().kotlinlangStyle()
    }
}

// Every published module goes to the personal Maven registry (mvn.pkgs.ujhhgtg.dev).
subprojects {
    plugins.withId("maven-publish") {
        extensions.configure<PublishingExtension> {
            repositories {
                maven {
                    name = "ujhhgtgMvn"
                    url = uri("https://mvn.pkgs.ujhhgtg.dev/")
                    credentials {
                        username =
                            providers
                                .gradleProperty("ujhhgtgMvnUsername")
                                .orElse(providers.environmentVariable("UJHHGTG_MVN_USERNAME"))
                                .orNull
                        password =
                            providers
                                .gradleProperty("ujhhgtgMvnPassword")
                                .orElse(providers.environmentVariable("UJHHGTG_MVN_PASSWORD"))
                                .orNull
                    }
                }
            }
        }
    }
}

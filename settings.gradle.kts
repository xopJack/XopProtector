pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "XopProtector"
include(":native")
include(":demo")
include(":packer")

apply(from = "gradle/unimp-sdk-libs.gradle")

// UniMP host needs local SDK AARs; skip when missing so packer/native/desktop still build.
val unimpLibsDir = extra["unimpSdkLibsDir"] as java.io.File?
if (unimpLibsDir != null && unimpLibsDir.isDirectory) {
    include(":unimp-host")
} else {
    logger.warn(
        "Skipping :unimp-host — UniMP SDK libs not found. " +
            "Set unimp.sdk.libs in local.properties to enable it."
    )
}

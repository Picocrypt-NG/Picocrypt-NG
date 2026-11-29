pluginManagement {
    buildscript {
        repositories {
            google()
        }
        dependencies {
            // Keep the R8 reproducibility fixes until AGP bundles them.
            classpath("com.android.tools:r8:9.5.34")
        }
    }
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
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

rootProject.name = "Picocrypt-NG"
include(":app")
 
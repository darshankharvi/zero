plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "com.zero.analysis"
    compileSdk = 36

    defaultConfig {
        minSdk = 29
        consumerProguardFiles("consumer-rules.pro")
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    kotlinOptions {
        jvmTarget = "11"
    }
}

// Map Android ABI to Rust Target
fun getRustTarget(abi: String): String {
    return when (abi) {
        "arm64-v8a" -> "aarch64-linux-android"
        "armeabi-v7a" -> "armv7-linux-androideabi"
        "x86" -> "i686-linux-android"
        "x86_64" -> "x86_64-linux-android"
        else -> throw GradleException("Unsupported ABI: $abi")
    }
}

// Define a task to build Rust code
tasks.register("cargoBuild") {
    doFirst {
        delete(file("target"))
    }
    doLast {
        // We'll build all standard targets to be safe
        val targets = listOf("aarch64-linux-android", "armv7-linux-androideabi", "i686-linux-android", "x86_64-linux-android")
        
        targets.forEach { target ->
            println("Building Rust for target: $target")
            exec {
                    commandLine("cargo", "build", "--release", "--target", target)
                    workingDir = file(".")
                    isIgnoreExitValue = false
                }
        }
    }
}

// Hook into pre-build
tasks.named("preBuild") {
    dependsOn("cargoBuild")
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.appcompat)
    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)
}

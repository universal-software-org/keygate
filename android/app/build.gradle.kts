import groovy.json.JsonSlurper

plugins {
    id("com.android.application")
}

val appId = "org.universalsoftware.keygate"

/** The four values Firebase needs, from the console's file if one is named. Never printed, never in the repo. */
fun firebaseValues(): Map<String, String> {
    val names = listOf("FCM_APP_ID", "FCM_API_KEY", "FCM_PROJECT_ID", "FCM_SENDER_ID")
    val path = (findProperty("keygate.googleServices") as String?) ?: System.getenv("KEYGATE_GOOGLE_SERVICES")
    if (path.isNullOrEmpty()) return names.associateWith { "" }
    fun bad(why: String): Nothing = throw GradleException("google-services.json: $why")
    val file = file(path)
    if (!file.isFile) bad("not found")
    val json = runCatching { JsonSlurper().parse(file) as Map<*, *> }.getOrElse { bad("not valid JSON") }
    fun Any?.at(key: String): Any? = (this as? Map<*, *>)?.get(key)
    val client = (json["client"] as? List<*>)?.firstOrNull {
        it.at("client_info").at("android_client_info").at("package_name") == appId
    } ?: bad("has no Android app $appId")
    val values = listOf(
        client.at("client_info").at("mobilesdk_app_id"),
        (client.at("api_key") as? List<*>)?.firstOrNull().at("current_key"),
        json["project_info"].at("project_id"),
        json["project_info"].at("project_number"),
    ).map { it?.toString().orEmpty() }
    if (values.any { !it.matches(Regex("[A-Za-z0-9_:.-]+")) }) bad("a needed value is missing")
    return names.zip(values).toMap()
}

/** Where scripts/make-release-key.sh put the release key. */
val keys = File(System.getenv("KEYGATE_ANDROID_KEYS") ?: "${System.getProperty("user.home")}/.config/keygate-android")
/** The Rust library for the two ABIs and for this PC's tests, built by build.sh. */
val rust = rootDir.resolve("build/rust")

android {
    namespace = appId
    compileSdk = 37
    buildToolsVersion = "36.0.0"
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = appId
        minSdk = 33
        targetSdk = 37
        versionCode = ((findProperty("keygate.versionCode") as String?) ?: System.getenv("KEYGATE_VERSION_CODE"))?.toIntOrNull() ?: 1
        versionName = ((findProperty("keygate.versionName") as String?) ?: System.getenv("KEYGATE_VERSION_NAME"))?.takeIf { it.isNotBlank() } ?: "0.1.0"
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
        firebaseValues().forEach { (name, value) -> buildConfigField("String", name, "\"$value\"") }
    }

    buildFeatures { buildConfig = true }

    sourceSets.getByName("main").jniLibs.directories.add(rust.resolve("jniLibs").path)

    signingConfigs {
        if (keys.resolve("release.p12").isFile) {
            create("release") {
                storeFile = keys.resolve("release.p12")
                storeType = "pkcs12"
                storePassword = keys.resolve("password").readText().trim()
                keyAlias = "keygate"
                keyPassword = storePassword
            }
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
        }
        release {
            isDebuggable = false
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        abortOnError = true
        checkReleaseBuilds = true
    }

    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    testOptions {
        unitTests.all {
            it.systemProperty("java.library.path", rust.resolve("host").path)
            it.maxHeapSize = "512m"
        }
    }
}

dependencies {
    // To be woken when a request waits (FCM).
    implementation("com.google.firebase:firebase-messaging:26.0.3")
    // Reads the pairing QR code on the phone itself, without Google's services.
    implementation("com.google.zxing:core:3.6.0")

    testImplementation("junit:junit:4.13.2")
    // Android has org.json built in; the JVM tests need a copy.
    testImplementation("org.json:json:20261213")
}

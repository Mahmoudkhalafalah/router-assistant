plugins { kotlin("jvm") version "2.4.21" }
configurations.all { exclude(group = "androidx.test"); exclude(module = "nativeruntime-dist-compat"); exclude(group = "androidx.test.espresso"); exclude(group = "androidx.annotation"); exclude(group = "androidx.lifecycle"); exclude(group = "androidx.tracing"); exclude(group = "androidx.concurrent") }
dependencies {
    testImplementation("org.robolectric:robolectric:4.14.1"); testImplementation("junit:junit:4.13.2")
    val apk = "$projectDir/../.."
    testImplementation(files("$apk/app/build/libs/app.jar", "$apk/core/build/libs/core.jar"))
    testImplementation("org.robolectric:android-all:14-robolectric-10818077")
}
tasks.register("cp") { val p = configurations["testRuntimeClasspath"]; doLast { p.files.forEach { println(it) } } }
tasks.test { useJUnit(); if (file("sdk").isDirectory) { systemProperty("robolectric.offline", "true"); systemProperty("robolectric.dependency.dir", "$projectDir/sdk") } // otherwise it downloads the simulated phones
    systemProperty("robolectric.enabledSdks", (findProperty("sdks") as String?) ?: "26,34"); maxHeapSize = "3g"
    jvmArgs("--add-opens=java.base/java.lang=ALL-UNNAMED", "--add-opens=java.base/java.util=ALL-UNNAMED", "--add-opens=java.base/java.net=ALL-UNNAMED", "--add-opens=java.base/java.io=ALL-UNNAMED"); testLogging { exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL; events("passed", "failed") } }

plugins { kotlin("jvm") }
kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_11) } }
java { sourceCompatibility = JavaVersion.VERSION_11; targetCompatibility = JavaVersion.VERSION_11 }
// The Android classes come from Maven Central, so the app builds without the Android SDK. tools/build-apk.sh makes R.java first.
dependencies { implementation(project(":core")); compileOnly("org.robolectric:android-all:14-robolectric-10818077") }
sourceSets.main { java.srcDir(layout.projectDirectory.dir("build/gen")) }
tasks.register("runtimeJars") { val p = configurations.runtimeClasspath; dependsOn(tasks.jar); inputs.files(p); doLast { println((listOf(tasks.jar.get().archiveFile.get().asFile) + p.get().files).joinToString(":")) } }
tasks.register("androidJar") { val p = configurations.compileClasspath; doLast { println(p.get().files) } }

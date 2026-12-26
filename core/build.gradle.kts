plugins { kotlin("jvm") }
kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_11) } }
java { sourceCompatibility = JavaVersion.VERSION_11; targetCompatibility = JavaVersion.VERSION_11 }
dependencies { testImplementation(kotlin("test-junit5")); testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.11.4") }
tasks.test {
    useJUnitPlatform()
    jvmArgs("-Dhttp.nonProxyHosts=*") // simulated routers run on this machine
    testLogging { events("failed"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}
tasks.register<JavaExec>("dev") { classpath = sourceSets.test.get().runtimeClasspath; mainClass.set("ra.DevServer"); workingDir = rootDir; args((findProperty("dev") as String? ?: "8123").split(" ")) }
tasks.register("devPath") { val p = sourceSets.test.get().runtimeClasspath; dependsOn(tasks.testClasses); doLast { println(p.asPath) } }

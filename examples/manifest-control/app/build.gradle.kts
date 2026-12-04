// PLANTED POSITIVE CONTROL for the sca-manifest fallback check.
// See README.md. Do not use these declarations in a real project.
dependencies {
    // Exact pin of a version with a known vulnerability: must be
    // detected (CVE-2021-44228, Log4Shell).
    implementation("org.apache.logging.log4j:log4j-core:2.14.1")
    // A platform/BOM import: the versions it manages are not
    // visible in this file; must be reported as unresolved.
    implementation(platform("org.springframework.boot:spring-boot-dependencies:3.3.0"))
    // No version: expected from the BOM above; must be unresolved.
    implementation("org.springframework.boot:spring-boot-starter-web")
    // A dynamic version: cannot be checked as written; unresolved.
    implementation("com.example:dynlib:1.+")
    // A version-catalog reference: resolves through
    // gradle/libs.versions.toml to an exact pin of a vulnerable
    // version (CVE-2023-2976); must be detected.
    implementation(libs.guava)
}

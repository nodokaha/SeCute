dependencies {
    implementation("org.apache.logging.log4j:log4j-core:2.14.1")
    implementation(platform("org.springframework.boot:spring-boot-dependencies:3.3.0"))
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("com.example:dynlib:1.+")
    implementation(libs.guava)
}

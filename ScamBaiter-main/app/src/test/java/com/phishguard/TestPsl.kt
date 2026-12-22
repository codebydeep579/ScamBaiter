package com.phishguard

/**
 * Loads the same `public_suffix_list.dat` the app ships in `assets/` from the unit-test
 * classpath, so tests exercise the real list rather than the small fallback.
 *
 * `app/build.gradle.kts` adds `src/main/assets` to the unit-test resources, which is what puts
 * the file on this classpath.
 */
object TestPsl {
    fun install() {
        if (PublicSuffixList.isInstalled()) return
        val stream = TestPsl::class.java.classLoader
            ?.getResourceAsStream("public_suffix_list.dat")
            ?: error(
                "public_suffix_list.dat not on the test classpath. Check that " +
                    "sourceSets[\"test\"].resources includes src/main/assets."
            )
        PublicSuffixList.install(PublicSuffixList.parse(stream))
    }
}

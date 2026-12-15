import os
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parent.parent
java_home = Path(os.environ["JAVA_HOME"])
cache = Path(os.environ.get("GRADLE_USER_HOME", Path.home() / ".gradle"))
artifacts = cache / "caches/modules-2/files-2.1"

def dependency(group, artifact, version):
    matches = sorted((artifacts / group / artifact / version).glob(f"*/{artifact}-{version}.jar"))
    if not matches:
        raise SystemExit(f"Dependency missing from Gradle cache: {group}:{artifact}:{version}")
    return matches[0]

def kotlin(artifact):
    return dependency("org.jetbrains.kotlin", artifact, "2.0.21")

def classpath(paths):
    return os.pathsep.join(map(str, paths))

stdlib = kotlin("kotlin-stdlib")
compiler = [
    kotlin("kotlin-compiler-embeddable"),
    kotlin("kotlin-script-runtime"),
    kotlin("kotlin-reflect"),
    kotlin("kotlin-daemon-embeddable"),
    stdlib,
    dependency("org.jetbrains.intellij.deps", "trove4j", "1.0.20200330"),
    dependency("org.jetbrains.kotlinx", "kotlinx-coroutines-core-jvm", "1.6.4"),
    dependency("org.jetbrains", "annotations", "13.0"),
]
runtime = [
    stdlib,
    dependency("net.java.dev.jna", "jna", "5.14.0"),
]
java = java_home / "bin/java"
target = root / "target"
generated = target / "generated/kotlin/dev/stade/core/stade_core_ffi.kt"
output = target / "kotlin-smoke.jar"
subprocess.run([
    java, "-cp", classpath(compiler), "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
    "-no-stdlib", "-no-reflect", "-jvm-target", "17", "-classpath", classpath(runtime),
    "-d", output, generated, root / "kotlin/Smoke.kt",
], check=True)
subprocess.run([
    java, f"-Djna.library.path={target / 'release'}",
    "-cp", classpath([output, *runtime]), "SmokeKt",
], check=True)

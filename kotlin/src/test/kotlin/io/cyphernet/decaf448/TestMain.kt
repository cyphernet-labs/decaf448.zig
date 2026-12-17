package io.cyphernet.decaf448

import java.lang.reflect.InvocationTargetException
import kotlin.test.Test

fun main() {
    val suites = listOf(
        Decaf448FfiTest(),
        Rfc9496Test(),
        Decaf448Test(),
    )
    var passed = 0
    for (suite in suites) {
        val cls = suite::class.java
        for (method in cls.declaredMethods.sortedBy { it.name }) {
            if (method.isAnnotationPresent(Test::class.java)) {
                try {
                    method.invoke(suite)
                    println("PASS ${cls.simpleName}.${method.name}")
                    passed += 1
                } catch (ex: InvocationTargetException) {
                    System.err.println("FAIL ${cls.simpleName}.${method.name}: ${ex.targetException}")
                    throw ex.targetException
                }
            }
        }
    }
    println("All $passed Kotlin/JVM Panama tests passed.")
}

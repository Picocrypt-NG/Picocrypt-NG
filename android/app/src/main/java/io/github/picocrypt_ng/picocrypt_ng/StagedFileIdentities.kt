package io.github.picocrypt_ng.picocrypt_ng

import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.attribute.BasicFileAttributes

/** Private copy identities live through native acknowledgement and terminal cleanup. */
internal class StagedFileIdentities {
    private val entries = mutableMapOf<File, Pcv3FilesystemNode>()
    // The single file or outer staging directory is recorded before its descendants.
    val root: File? get() = entries.keys.firstOrNull()

    private fun inspect(file: File): Pcv3FilesystemNode? {
        if (System.getProperty("java.vm.name").equals("Dalvik", ignoreCase = true)) {
            return AndroidPcv3FilesystemBoundary.lstat(file)
        }
        // Local JVM tests use the filesystem's device and inode key.
        val attributes = try {
            Files.readAttributes(file.toPath(), BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        } catch (_: NoSuchFileException) {
            return null
        }
        return Pcv3FilesystemNode(requireNotNull(attributes.fileKey()).toString(), when {
            attributes.isRegularFile -> Pcv3FilesystemKind.REGULAR
            attributes.isDirectory -> Pcv3FilesystemKind.DIRECTORY
            else -> Pcv3FilesystemKind.OTHER
        })
    }

    fun remember(file: File, expected: Pcv3FilesystemNode? = null): Pcv3FilesystemNode {
        val node = inspect(file) ?: throw IOException("Private copy missing")
        if (node.kind == Pcv3FilesystemKind.OTHER || expected != null && node != expected ||
            entries.putIfAbsent(file, node) != null
        ) {
            throw IOException("Invalid private copy identity")
        }
        return node
    }

    // Existing deletion uses a no-follow root. Refuse an exchanged name or a
    // newly arrived unowned child before asking it to remove an entire tree.
    fun unchanged(): Boolean = entries.all { (file, node) ->
        val current = inspect(file) ?: return@all true
        current == node && (node.kind != Pcv3FilesystemKind.DIRECTORY ||
            file.listFiles()?.all { it in entries } == true)
    }
}

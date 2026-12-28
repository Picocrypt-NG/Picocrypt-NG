package io.github.picocrypt_ng.picocrypt_ng

import java.io.File
import java.util.Locale
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Document
import org.w3c.dom.Element

class LocalizationResourcesTest {
    private val stringsFile = File("src/main/res/values/strings.xml")
    private val document by lazy {
        DocumentBuilderFactory.newInstance()
            .newDocumentBuilder()
            .parse(stringsFile)
    }
    private val translatedCatalogs by lazy {
        localeSpecs
            .filter { it.file.isFile }
            .map { spec -> Catalog(spec, parseDocument(spec.file)) }
    }
    private val catalogs by lazy {
        listOf(Catalog(baseLocaleSpec, document)) + translatedCatalogs
    }

    @Test
    fun `release locale filters catalogs and semantic checks stay in lockstep`() {
        val configuredLocales = System.getProperty(releaseLocaleFiltersProperty)
            ?.split(",")
            ?.filter(String::isNotBlank)
            .orEmpty()
        check(configuredLocales.isNotEmpty()) {
            "Missing $releaseLocaleFiltersProperty; run this test through Gradle"
        }
        val configuredCatalogDirectories = configuredLocales
            .map { locale ->
                if (locale == baseLocaleSpec.tag) {
                    baseLocaleSpec.resourceDirectory
                } else {
                    "values-$locale"
                }
            }
            .toSortedSet()
        val repositoryCatalogDirectories = stringsFile.parentFile
            ?.parentFile
            ?.listFiles()
            .orEmpty()
            .filter { directory ->
                directory.isDirectory &&
                    (directory.name == "values" || directory.name.startsWith("values-")) &&
                    File(directory, "strings.xml").isFile
            }
            .map(File::getName)
            .toSortedSet()
        val semanticallyCheckedDirectories = (listOf(baseLocaleSpec) + localeSpecs)
            .map(LocaleSpec::resourceDirectory)
            .toSortedSet()

        assertEquals(
            "Repo-owned strings.xml catalogs must exactly match androidResources.localeFilters",
            configuredCatalogDirectories,
            repositoryCatalogDirectories,
        )
        assertEquals(
            "Every release catalog must participate in localization semantic checks",
            configuredCatalogDirectories,
            semanticallyCheckedDirectories,
        )
    }

    @Test
    fun `app name stays non translatable`() {
        val appName = stringElement("app_name")

        assertEquals("false", appName.getAttribute("translatable"))
        assertEquals("Picocrypt-NG", appName.textContent)
    }

    @Test
    fun `every plural resource defines an other quantity`() {
        val missingOther = catalogs.flatMap { catalog ->
            pluralElements(catalog.document)
                .filter { element -> pluralItems(element).none { it.first == "other" } }
                .map { "${catalog.spec.tag}:${it.getAttribute("name")}" }
        }

        assertTrue("Plural resources missing quantity=\"other\": $missingOther", missingOther.isEmpty())
    }

    @Test
    fun `catalogs do not use file parenthetical shortcuts`() {
        val offenders = catalogs.flatMap { catalog ->
            textResources(catalog.document)
                .filter { it.text.contains("file(s)", ignoreCase = true) }
                .map { "${catalog.spec.displayName} ${it.name}: ${it.text}" }
        }

        assertTrue("Use real plural resources instead of file(s): $offenders", offenders.isEmpty())
    }

    @Test
    fun `formatted strings use positional placeholders`() {
        val offenders = catalogs.flatMap { catalog ->
            textResources(catalog.document).flatMap { resource ->
                formatSpecifiers.findAll(resource.text)
                    .filter { it.groups[1] == null }
                    .map { "${catalog.spec.displayName} ${resource.name}: ${resource.text}" }
            }
        }.distinct()

        assertTrue("Formatted resources must use positional placeholders: $offenders", offenders.isEmpty())
    }

    @Test
    fun `typed status and error formats stay exact in every catalog`() {
        catalogs.forEach { catalog ->
            exactStringFormatContracts.forEach { (name, expected) ->
                assertEquals(
                    "${catalog.spec.displayName} string $name placeholder contract",
                    expected,
                    formatSpecifiersIn(stringElement(catalog.document, name).textContent),
                )
            }

            exactPluralFormatContracts.forEach { (name, expected) ->
                pluralItems(pluralElement(catalog.document, name)).forEach { (quantity, text) ->
                    assertEquals(
                        "${catalog.spec.displayName} plural $name[$quantity] placeholder contract",
                        expected,
                        formatSpecifiersIn(text),
                    )
                }
            }
        }
    }

    @Test
    fun `translated catalogs mirror the exact ordered base resource schema`() {
        val expectedSchema = resourceSchema(document, excludeNonTranslatable = true)

        translatedCatalogs.forEach { catalog ->
            assertEquals(
                "${catalog.spec.displayName} ordered resource schema",
                expectedSchema,
                resourceSchema(catalog.document, excludeNonTranslatable = false),
            )
        }
    }

    @Test
    fun `catalog resource names are unique and visible values are not blank`() {
        catalogs.forEach { catalog ->
            val strings = stringElements(catalog.document)
            val plurals = pluralElements(catalog.document)
            val stringNames = strings.map { it.getAttribute("name") }
            val pluralNames = plurals.map { it.getAttribute("name") }
            val duplicateStrings = duplicateValues(stringNames)
            val duplicatePlurals = duplicateValues(pluralNames)
            val crossTypeDuplicates = stringNames.toSet().intersect(pluralNames.toSet())
            val blankStrings = strings
                .filter { it.getAttribute("name").isBlank() || it.textContent.isBlank() }
                .map { it.getAttribute("name") }
            val blankPlurals = plurals
                .filter { it.getAttribute("name").isBlank() || pluralItems(it).isEmpty() }
                .map { it.getAttribute("name") }
            val invalidPluralItems = plurals.flatMap { plural ->
                val name = plural.getAttribute("name")
                val items = pluralItems(plural)
                val duplicateQuantities = duplicateValues(items.map { it.first })
                    .map { "$name[$it] duplicate" }
                val blanks = items
                    .filter { (quantity, text) -> quantity.isBlank() || text.isBlank() }
                    .map { (quantity, _) -> "$name[$quantity] blank" }
                duplicateQuantities + blanks
            }

            assertTrue("${catalog.spec.displayName} duplicate strings: $duplicateStrings", duplicateStrings.isEmpty())
            assertTrue("${catalog.spec.displayName} duplicate plurals: $duplicatePlurals", duplicatePlurals.isEmpty())
            assertTrue(
                "${catalog.spec.displayName} names shared by string and plural resources: $crossTypeDuplicates",
                crossTypeDuplicates.isEmpty(),
            )
            assertTrue("${catalog.spec.displayName} blank string resources: $blankStrings", blankStrings.isEmpty())
            assertTrue("${catalog.spec.displayName} blank plural resources: $blankPlurals", blankPlurals.isEmpty())
            assertTrue(
                "${catalog.spec.displayName} blank or duplicate plural items: $invalidPluralItems",
                invalidPluralItems.isEmpty(),
            )
        }
    }

    @Test
    fun `renderer and localized error boundary resources exist in every catalog`() {
        catalogs.forEach { catalog ->
            val stringNames = stringElements(catalog.document)
                .map { it.getAttribute("name") }
                .toSet()
            val missingStrings = requiredRendererStrings
                .plus(requiredErrorBoundaryStrings)
                .filterNot(stringNames::contains)
            val pluralNames = pluralNames(catalog.document).toSet()
            val missingPlurals = requiredRendererPlurals.filterNot(pluralNames::contains)

            assertTrue("${catalog.spec.displayName} missing required strings: $missingStrings", missingStrings.isEmpty())
            assertTrue("${catalog.spec.displayName} missing required plurals: $missingPlurals", missingPlurals.isEmpty())
        }
    }

    @Test
    fun `catalog plurals use locale specific quantity categories`() {
        catalogs.forEach { catalog ->
            pluralNames(catalog.document).forEach { name ->
                val quantities = pluralItems(pluralElement(catalog.document, name)).map { it.first }

                assertEquals(
                    "${catalog.spec.displayName} plural $name quantities",
                    catalog.spec.quantities,
                    quantities,
                )
            }
        }
    }

    @Test
    fun `French progress item count agrees with the total quantity`() {
        val french = translatedCatalogs.single { it.spec.tag == "fr" }
        val forms = pluralItems(pluralElement(french.document, "progress_item_count")).toMap()
        val cases = listOf(
            Triple("other", 10L, "1 sur 10 éléments"),
            Triple("one", 1L, "1 sur 1 élément"),
        )

        cases.forEach { (quantity, total, expected) ->
            assertEquals(
                "French progress count for 1/$total",
                expected,
                String.format(Locale.FRENCH, forms.getValue(quantity), 1L, total),
            )
        }
    }

    @Test
    fun `every translated string and plural preserves its exact technical contract`() {
        val baseStrings = stringElements(document)
            .filterNot { it.getAttribute("translatable") == "false" }
            .associate { it.getAttribute("name") to resourceContract(it.textContent) }
        val stringMismatches = translatedCatalogs.flatMap { catalog ->
            stringElements(catalog.document)
                .filter { translated ->
                    resourceContract(translated.textContent) != baseStrings[translated.getAttribute("name")]
                }
                .map { translated ->
                    val name = translated.getAttribute("name")
                    "${catalog.spec.tag}:$name ${resourceContract(translated.textContent)} != ${baseStrings[name]}"
                }
            }

        val basePluralOther = pluralElements(document)
            .associate { plural ->
                val name = plural.getAttribute("name")
                val other = pluralItems(plural).first { it.first == "other" }.second
                name to resourceContract(other)
            }
        val pluralMismatches = translatedCatalogs.flatMap { catalog ->
            pluralElements(catalog.document).flatMap { plural ->
                val name = plural.getAttribute("name")
                val expected = basePluralOther[name]
                pluralItems(plural)
                    .filter { (_, text) -> resourceContract(text) != expected }
                    .map { (quantity, text) ->
                        "${catalog.spec.tag}:$name[$quantity] ${resourceContract(text)} != $expected"
                    }
            }
        }

        val basePluralMismatches = pluralElements(document).flatMap { plural ->
            val name = plural.getAttribute("name")
            val expected = basePluralOther.getValue(name)
            pluralItems(plural)
                .filter { (_, text) -> resourceContract(text) != expected }
                .map { (quantity, text) ->
                    "base:$name[$quantity] ${resourceContract(text)} != $expected"
                }
        }
        val contractMismatches = stringMismatches + basePluralMismatches + pluralMismatches

        assertTrue(
            "Resources must preserve placeholders, literal percent signs and digits, extensions, " +
                "and invariant technical tokens: $contractMismatches",
            contractMismatches.isEmpty(),
        )
    }

    @Test
    fun `translated high risk wording keeps security meaning`() {
        translatedCatalogs.forEach { catalog ->
            securityRequiredTerms.getValue(catalog.spec.tag).forEach { (name, terms) ->
                assertCatalogContains(catalog, name, *terms.toTypedArray())
            }

            val deniabilityCopy = deniabilityResourceNames
                .joinToString(separator = "\n") { name ->
                    stringElement(catalog.document, name).textContent.lowercase()
                }
            securityForbiddenDeniabilityTerms.getValue(catalog.spec.tag).forEach { term ->
                assertFalse(
                    "${catalog.spec.displayName} deniability copy must not contain forbidden claim '$term'",
                    deniabilityCopy.contains(term.lowercase()),
                )
            }

            val forceDecryptCopy = stringElement(catalog.document, "force_decrypt_warning")
                .textContent
                .lowercase()
            securityForbiddenForceTerms.getValue(catalog.spec.tag).forEach { term ->
                assertFalse(
                    "${catalog.spec.displayName} force-decrypt copy must not contain forbidden claim '$term'",
                    forceDecryptCopy.contains(term.lowercase()),
                )
            }

            val allCopy = textResources(catalog.document).joinToString(separator = "\n") { it.text }
            catalogForbiddenTerms[catalog.spec.tag].orEmpty().forEach { term ->
                assertFalse(
                    "${catalog.spec.displayName} catalog must not mix terminology '$term'",
                    allCopy.contains(term),
                )
            }
        }

        val russian = translatedCatalogs.firstOrNull { it.spec.tag == "ru" } ?: return
        val authenticationCopy = textResources(russian.document)
            .joinToString(separator = "\n") { it.text.lowercase() }
        assertFalse(
            "Russian authentication copy must not imply accounts, logins, or authorization",
            disallowedRussianAuthenticationWords.containsMatchIn(authenticationCopy),
        )
    }

    @Test
    fun `technical filename extensions stay format arguments`() {
        assertContainsWords("error_split_volume_not_supported", "not supported", "recombine")
        translatedCatalogs.forEach { catalog ->
            assertCatalogContains(
                catalog,
                "error_split_volume_not_supported",
                *splitVolumeRequiredTerms.getValue(catalog.spec.tag).toTypedArray(),
            )
        }

        val rawExtensionMentions = catalogs.flatMap { catalog ->
            textResources(catalog.document)
                .filter { it.name != "app_name" }
                .filter { resource -> rawFilenameExtension.containsMatchIn(resource.text) }
                .map { "${catalog.spec.displayName} ${it.name}: ${it.text}" }
        }

        assertTrue(
            "Translator-facing strings must pass technical filename extensions as arguments: $rawExtensionMentions",
            rawExtensionMentions.isEmpty(),
        )
    }

    @Test
    fun `counted keyfile and selected file labels are plural resources`() {
        assertPlural("keyfiles_count")
        assertPlural("keyfiles_required_count")
        assertPlural("selected_files_count")
    }

    @Test
    fun `high risk wording keeps security meaning`() {
        assertContainsWords("force_decrypt_warning", "unverified", "corrupted")
        assertContainsWords("error_data_corrupted", "unverified", "corrupted")
        assertContainsWords("error_corrupt_header", "header", "damaged")
        assertContainsWords("error_decrypt_retry_only", "only", "decryption", "force decrypt")
        assertContainsWords("comments_plaintext_warning", "plaintext metadata")
        assertContainsWords("comments_encrypted", "encrypted", "d1")
        assertContainsWords("comments_switch_warning", "plaintext", "clear")
        assertContainsWords("error_auth_failed", "authentication", "password", "keyfile")
        assertContainsWords("deniability_note", "deniability mode", "metadata", "cannot be previewed")
        assertContainsWords("deniability_password_required", "deniability", "non-empty password")
        assertContainsWords(
            "error_keyfile_writes_disabled",
            "new v2 volumes",
            "keyfiles",
            "cannot",
            "pcv3",
            "instead",
            "existing",
            "decrypted",
        )
        assertContainsWords(
            "prevent_screenshots_description",
            "screenshots",
            "screen recording",
            "recent apps",
        )

        val deniabilityCopy = textResources()
            .filter { it.name.contains("deniability") }
            .joinToString(separator = "\n") { it.text.lowercase() }
        assertFalse("Deniability copy must not promise anonymity", deniabilityCopy.contains("anonymous"))
        assertFalse("Deniability copy must not call deniability a hidden mode", deniabilityCopy.contains("hidden mode"))

        val authenticationCopy = textResources()
            .joinToString(separator = "\n") { it.text.lowercase() }
        assertFalse(
            "Authentication copy must not imply Picocrypt-NG has accounts, logins, or authorization",
            disallowedAuthenticationWords.containsMatchIn(authenticationCopy),
        )
    }

    @Test
    fun `status resources keep invariant units and pass digits in every catalog`() {
        catalogs.forEach { catalog ->
            rateStatusResourceNames.forEach { name ->
                val text = stringElement(catalog.document, name).textContent
                assertTrue("${catalog.spec.displayName} $name must preserve MiB: $text", text.contains("MiB"))
                assertTrue("${catalog.spec.displayName} $name must preserve ETA: $text", text.contains("ETA"))
            }

            val verificationDigits = Regex("""\d+""")
                .findAll(stringElement(catalog.document, "status_verifying_integrity").textContent)
                .map { it.value }
                .toList()
                .sorted()
            assertEquals(
                "${catalog.spec.displayName} verify-first status must preserve both pass digits",
                listOf("1", "2"),
                verificationDigits,
            )
        }
    }

    @Test
    fun `high risk translations are not untranslated English`() {
        val baseHighRiskValues = highRiskResourceNames.associateWith { name ->
            normalizedValue(stringElement(name).textContent)
        }
        val untranslated = translatedCatalogs.flatMap { catalog ->
            highRiskResourceNames
                .filterNot(intentionallyInvariantHighRiskResources::contains)
                .filter { name ->
                    normalizedValue(stringElement(catalog.document, name).textContent) ==
                        baseHighRiskValues.getValue(name)
                }
                .map { name -> "${catalog.spec.tag}:$name" }
        }

        assertTrue(
            "Required resources must not silently fall back to English: $untranslated",
            untranslated.isEmpty(),
        )
    }

    @Test
    fun `independent model review corrections preserve their semantic reasons`() {
        translatedCatalogs.forEach { catalog ->
            modelReviewCorrectionGuards[catalog.spec.tag].orEmpty().forEach { (name, guard) ->
                val text = stringElement(catalog.document, name).textContent
                guard.requiredFragments.forEach { fragment ->
                    assertTrue(
                        "${catalog.spec.displayName} $name must retain reviewed meaning '$fragment': $text",
                        text.contains(fragment, ignoreCase = true),
                    )
                }
                guard.forbiddenFragments.forEach { fragment ->
                    assertFalse(
                        "${catalog.spec.displayName} $name must reject reviewed defect '$fragment': $text",
                        text.contains(fragment, ignoreCase = true),
                    )
                }
            }
        }
    }

    @Test
    fun `authentication wording guards reject account login and authorization terms`() {
        val blockedTerms = listOf(
            "account",
            "login",
            "log in",
            "sign in",
            "signin",
            "authorization",
            "authorize",
            "authorized",
        )

        val missedTerms = blockedTerms.filterNot { term ->
            disallowedAuthenticationWords.containsMatchIn("Volume $term failed")
        }
        val blockedRussianTerms = listOf(
            "аккаунт",
            "учётная запись",
            "логин",
            "вход",
            "авторизация",
        )
        val missedRussianTerms = blockedRussianTerms.filterNot { term ->
            disallowedRussianAuthenticationWords.containsMatchIn("Ошибка $term тома")
        }

        assertTrue("Authentication wording guard missed: $missedTerms", missedTerms.isEmpty())
        assertTrue(
            "Russian authentication wording guard missed: $missedRussianTerms",
            missedRussianTerms.isEmpty(),
        )
    }

    private fun stringElement(name: String): Element {
        return stringElement(document, name)
    }

    private fun parseDocument(file: File): Document {
        return DocumentBuilderFactory.newInstance()
            .newDocumentBuilder()
            .parse(file)
    }

    private fun stringElement(document: Document, name: String): Element {
        val nodes = document.getElementsByTagName("string")
        for (index in 0 until nodes.length) {
            val element = nodes.item(index) as Element
            if (element.getAttribute("name") == name) return element
        }
        throw AssertionError("Missing string resource: $name")
    }

    private fun pluralElement(name: String): Element {
        return pluralElement(document, name)
    }

    private fun pluralElement(document: Document, name: String): Element {
        return pluralElements(document).firstOrNull { it.getAttribute("name") == name }
            ?: throw AssertionError("Missing plurals resource: $name")
    }

    private fun pluralElements(document: Document = this.document): List<Element> {
        val nodes = document.getElementsByTagName("plurals")
        return List(nodes.length) { index -> nodes.item(index) as Element }
    }

    private fun pluralNames(document: Document): List<String> {
        return pluralElements(document).map { it.getAttribute("name") }
    }

    private fun pluralItems(element: Element): List<Pair<String, String>> {
        val items = element.getElementsByTagName("item")
        return List(items.length) { index ->
            val item = items.item(index) as Element
            item.getAttribute("quantity") to item.textContent
        }
    }

    private fun textResources(): List<TextResource> {
        return textResources(document)
    }

    private fun textResources(document: Document): List<TextResource> {
        val strings = document.getElementsByTagName("string")
        val stringResources = List(strings.length) { index ->
            val element = strings.item(index) as Element
            TextResource(element.getAttribute("name"), element.textContent)
        }
        val pluralResources = pluralElements(document).flatMap { plural ->
            val pluralName = plural.getAttribute("name")
            pluralItems(plural).map { (quantity, value) ->
                TextResource("$pluralName[$quantity]", value)
            }
        }
        return stringResources + pluralResources
    }

    private fun assertPlural(name: String) {
        val items = pluralItems(pluralElement(name))

        assertEquals(
            "Plural $name should define one and other exactly once",
            listOf("one", "other"),
            items.map { it.first }.sorted(),
        )
        items.forEach { (quantity, text) ->
            assertEquals(
                "Plural $name[$quantity] should format its count exactly once",
                listOf("%1\$d"),
                formatSpecifiersIn(text),
            )
        }
    }

    private fun assertContainsWords(name: String, vararg words: String) {
        val text = stringElement(name).textContent.lowercase()
        words.forEach { word ->
            assertTrue("$name must contain \"$word\": $text", text.contains(word))
        }
    }

    private fun assertCatalogContains(catalog: Catalog, name: String, vararg fragments: String) {
        val text = stringElement(catalog.document, name).textContent.lowercase()
        fragments.forEach { fragment ->
            assertTrue(
                "${catalog.spec.displayName} $name must contain \"$fragment\": $text",
                text.contains(fragment.lowercase()),
            )
        }
    }

    private fun stringElements(document: Document): List<Element> {
        val nodes = document.getElementsByTagName("string")
        return List(nodes.length) { index -> nodes.item(index) as Element }
    }

    private fun resourceSchema(
        document: Document,
        excludeNonTranslatable: Boolean,
    ): List<ResourceName> {
        val schema = mutableListOf<ResourceName>()
        val children = document.documentElement.childNodes
        for (index in 0 until children.length) {
            val element = children.item(index) as? Element ?: continue
            if (element.tagName != "string" && element.tagName != "plurals") continue
            if (excludeNonTranslatable && element.getAttribute("translatable") == "false") continue
            schema += ResourceName(element.tagName, element.getAttribute("name"))
        }
        return schema
    }

    private fun formatSpecifiersIn(text: String): List<String> {
        return formatSpecifiers.findAll(text).map { match -> match.value }.toList().sorted()
    }

    private fun normalizedValue(text: String): String {
        return text.trim().lowercase().replace(Regex("""\s+"""), " ")
    }

    private fun resourceContract(text: String): ResourceContract {
        val withoutPlaceholders = formatSpecifiers.replace(text, "").replace("%%", "")
        return ResourceContract(
            placeholders = formatSpecifiersIn(text),
            literalPercentCount = literalPercent.findAll(text).count(),
            literalDigits = literalDigits.findAll(withoutPlaceholders).map { it.value }.toList().sorted(),
            extensions = technicalExtension.findAll(withoutPlaceholders).map { it.value }.toList().sorted(),
            invariantCounts = invariantTechnicalTokens.associateWith { token -> text.windowed(token.length).count { it == token } },
        )
    }

    private fun duplicateValues(values: List<String>): List<String> {
        return values.groupingBy { it }.eachCount()
            .filterValues { it > 1 }
            .keys
            .toList()
    }

    private data class Catalog(val spec: LocaleSpec, val document: Document)

    private data class LocaleSpec(
        val tag: String,
        val displayName: String,
        val resourceDirectory: String,
        val quantities: List<String>,
    ) {
        val file = File("src/main/res/$resourceDirectory/strings.xml")
    }

    private data class ResourceName(val type: String, val name: String)

    private data class ResourceContract(
        val placeholders: List<String>,
        val literalPercentCount: Int,
        val literalDigits: List<String>,
        val extensions: List<String>,
        val invariantCounts: Map<String, Int>,
    )

    private data class ReviewCorrectionGuard(
        val requiredFragments: List<String>,
        val forbiddenFragments: List<String>,
    )

    private data class TextResource(val name: String, val text: String)

    private companion object {
        private const val releaseLocaleFiltersProperty = "picocrypt.releaseLocaleFilters"
        private val baseLocaleSpec = LocaleSpec(
            tag = "en",
            displayName = "English",
            resourceDirectory = "values",
            quantities = listOf("one", "other"),
        )
        private val localeSpecs = listOf(
            LocaleSpec("ru", "Russian", "values-ru", listOf("one", "few", "many", "other")),
            LocaleSpec("de", "German", "values-de", listOf("one", "other")),
            LocaleSpec("fr", "French", "values-fr", listOf("one", "many", "other")),
            LocaleSpec("es", "Spanish", "values-es", listOf("one", "many", "other")),
            LocaleSpec("zh-Hans", "Simplified Chinese", "values-b+zh+Hans", listOf("other")),
            LocaleSpec("hi", "Hindi", "values-hi", listOf("one", "other")),
            LocaleSpec("ko", "Korean", "values-ko", listOf("other")),
            LocaleSpec("ar", "Arabic", "values-ar", listOf("zero", "one", "two", "few", "many", "other")),
            LocaleSpec("ca", "Catalan", "values-ca", listOf("one", "many", "other")),
            LocaleSpec("et", "Estonian", "values-et", listOf("one", "other")),
            LocaleSpec("fi", "Finnish", "values-fi", listOf("one", "other")),
            LocaleSpec("it", "Italian", "values-it", listOf("one", "many", "other")),
            LocaleSpec("pt-BR", "Brazilian Portuguese", "values-pt-rBR", listOf("one", "many", "other")),
            LocaleSpec("ja", "Japanese", "values-ja", listOf("other")),
            LocaleSpec("pl", "Polish", "values-pl", listOf("one", "few", "many", "other")),
            LocaleSpec("uk", "Ukrainian", "values-uk", listOf("one", "few", "many", "other")),
            LocaleSpec("tr", "Turkish", "values-tr", listOf("one", "other")),
            LocaleSpec("zh-Hant", "Traditional Chinese", "values-b+zh+Hant", listOf("other")),
            LocaleSpec("nl", "Dutch", "values-nl", listOf("one", "other")),
            LocaleSpec("id", "Indonesian", "values-in", listOf("other")),
            LocaleSpec("fa", "Persian", "values-fa", listOf("one", "other")),
            LocaleSpec("vi", "Vietnamese", "values-vi", listOf("other")),
            LocaleSpec("pt-PT", "European Portuguese", "values-pt-rPT", listOf("one", "many", "other")),
            LocaleSpec("cs", "Czech", "values-cs", listOf("one", "few", "many", "other")),
            LocaleSpec("sv", "Swedish", "values-sv", listOf("one", "other")),
            LocaleSpec("he", "Hebrew", "values-iw", listOf("one", "two", "other")),
            LocaleSpec("bn", "Bengali", "values-bn", listOf("one", "other")),
            LocaleSpec("th", "Thai", "values-th", listOf("other")),
            LocaleSpec("ro", "Romanian", "values-ro", listOf("one", "few", "other")),
        )
        private val securityRequiredTerms = mapOf(
            "ru" to mapOf(
                "comments_plaintext_warning" to listOf("открыт", "метадан", "секрет"),
                "force_decrypt_warning" to listOf("целостност", "принуд", "непровер", "повреж"),
                "error_auth_failed" to listOf("аутентиф", "парол", "ключев", "поряд"),
                "error_data_corrupted" to listOf("целостност", "не провер", "повреж"),
                "error_corrupt_header" to listOf("заголов", "повреж"),
                "error_decrypt_retry_only" to listOf("только", "расшифр", "принуд"),
                "deniability_note" to listOf("правдоподоб", "метадан", "до расшифров", "неизвест"),
                "deniability_password_required" to listOf("правдоподоб", "непуст", "парол"),
                "error_keyfile_writes_disabled" to listOf("нов", "v2", "ключ-файл", "pcv3", "явное", "существ", "расшифр"),
                "prevent_screenshots_description" to listOf("сним", "запис", "недавн"),
            ),
            "de" to mapOf(
                "comments_plaintext_warning" to listOf("Klartext-Metadaten", "Geheimnisse"),
                "force_decrypt_warning" to listOf("Integritätsprüfung", "erzwungener Entschlüsselung", "nicht verifizierte Ausgabe", "beschädigt"),
                "error_auth_failed" to listOf("Authentifizierung", "Passwort", "Schlüsseldateien", "Reihenfolge"),
                "error_data_corrupted" to listOf("Integritätsprüfung", "nicht verifiziert", "beschädigt"),
                "error_corrupt_header" to listOf("Header", "beschädigt"),
                "error_decrypt_retry_only" to listOf("Nur", "Entschlüsselung", "erzwungener"),
                "deniability_note" to listOf("Abstreitbarkeitsmodus", "Header-Metadaten", "vor der Entschlüsselung", "unbekannt"),
                "deniability_password_required" to listOf("Abstreitbarkeit", "nicht leeres Passwort"),
                "error_keyfile_writes_disabled" to listOf("Neue", "v2", "Schlüsseldateien", "PCV3", "stattdessen", "Vorhandene", "entschlüsselt"),
                "prevent_screenshots_description" to listOf("Screenshots", "Bildschirmaufnahmen", "zuletzt verwendeten Apps"),
            ),
            "fr" to mapOf(
                "comments_plaintext_warning" to listOf("métadonnées en clair", "secret"),
                "force_decrypt_warning" to listOf("contrôle d’intégrité", "déchiffrement forcé", "sortie non vérifiée", "corrompue"),
                "error_auth_failed" to listOf("authentification", "mot de passe", "fichiers-clés", "ordre"),
                "error_data_corrupted" to listOf("contrôle d’intégrité", "pas vérifiée", "corrompue"),
                "error_corrupt_header" to listOf("en-tête", "endommagé"),
                "error_decrypt_retry_only" to listOf("Seules", "déchiffrement", "forcé"),
                "deniability_note" to listOf("déni plausible", "métadonnées de l’en-tête", "avant le déchiffrement", "inconnus"),
                "deniability_password_required" to listOf("déni plausible", "mot de passe non vide"),
                "error_keyfile_writes_disabled" to listOf("nouveaux volumes v2", "fichiers-clés", "PCV3", "explicitement", "existants", "déchiffrables"),
                "prevent_screenshots_description" to listOf("captures", "enregistrements", "applications récentes"),
            ),
            "es" to mapOf(
                "comments_plaintext_warning" to listOf("metadatos en texto claro", "secretos"),
                "force_decrypt_warning" to listOf("verificación de integridad", "descifrado forzado", "salida no verificada", "dañada"),
                "error_auth_failed" to listOf("autenticación", "contraseña", "archivos de clave", "orden"),
                "error_data_corrupted" to listOf("verificación de integridad", "no está verificada", "dañada"),
                "error_corrupt_header" to listOf("encabezado", "dañado"),
                "error_decrypt_retry_only" to listOf("Solo", "descifrado", "forzado"),
                "deniability_note" to listOf("negación plausible", "metadatos del encabezado", "antes del descifrado", "desconocen"),
                "deniability_password_required" to listOf("negación plausible", "contraseña no vacía"),
                "error_keyfile_writes_disabled" to listOf("volúmenes v2 nuevos", "archivos de clave", "PCV3", "en su lugar", "existentes", "descifrar"),
                "prevent_screenshots_description" to listOf("capturas", "grabación", "aplicaciones recientes"),
            ),
            "zh-Hans" to mapOf(
                "comments_plaintext_warning" to listOf("明文元数据", "秘密"),
                "force_decrypt_warning" to listOf("完整性检查", "强制解密", "未经验证", "损坏"),
                "error_auth_failed" to listOf("认证", "密码", "密钥文件", "顺序"),
                "error_data_corrupted" to listOf("完整性检查", "未经验证", "损坏"),
                "error_corrupt_header" to listOf("标头", "损坏"),
                "error_decrypt_retry_only" to listOf("只有", "解密", "强制"),
                "deniability_note" to listOf("可否认性", "标头元数据", "解密前", "未知"),
                "deniability_password_required" to listOf("可否认性", "非空密码"),
                "error_keyfile_writes_disabled" to listOf("新", "v2", "密钥文件", "PCV3", "改用", "现有", "解密"),
                "prevent_screenshots_description" to listOf("截屏", "屏幕录制", "最近使用的应用"),
            ),
            "hi" to mapOf(
                "comments_plaintext_warning" to listOf("सादा-पाठ मेटाडेटा", "गुप्त"),
                "force_decrypt_warning" to listOf("अखंडता जाँच", "बलपूर्वक डिक्रिप्ट", "असत्यापित आउटपुट", "क्षतिग्रस्त"),
                "error_auth_failed" to listOf("प्रमाणीकरण", "पासवर्ड", "कुंजी फ़ाइलें", "क्रम"),
                "error_data_corrupted" to listOf("अखंडता जाँच", "असत्यापित", "क्षतिग्रस्त"),
                "error_corrupt_header" to listOf("हेडर", "क्षतिग्रस्त"),
                "error_decrypt_retry_only" to listOf("केवल", "डिक्रिप्शन", "बलपूर्वक"),
                "deniability_note" to listOf("विश्वसनीय इनकार", "हेडर मेटाडेटा", "डिक्रिप्ट करने से पहले", "अज्ञात"),
                "deniability_password_required" to listOf("विश्वसनीय इनकार", "खाली न होने वाला पासवर्ड"),
                "error_keyfile_writes_disabled" to listOf("नए", "v2", "कुंजी फ़ाइल", "PCV3", "इसके बजाय", "मौजूदा", "डिक्रिप्ट"),
                "prevent_screenshots_description" to listOf("स्क्रीनशॉट", "स्क्रीन रिकॉर्डिंग", "हाल के ऐप्स"),
            ),
            "ko" to mapOf(
                "comments_plaintext_warning" to listOf("평문 메타데이터", "비밀"),
                "force_decrypt_warning" to listOf("무결성 검사", "강제 복호화", "검증되지 않은 출력", "손상"),
                "error_auth_failed" to listOf("인증", "비밀번호", "키 파일", "순서"),
                "error_data_corrupted" to listOf("무결성 검사", "검증되지", "손상"),
                "error_corrupt_header" to listOf("헤더", "손상"),
                "error_decrypt_retry_only" to listOf("복호화", "강제 복호화"),
                "deniability_note" to listOf("부인 가능", "헤더 메타데이터", "복호화 전", "알 수"),
                "deniability_password_required" to listOf("부인 가능", "빈 비밀번호", "사용할 수 없습니다"),
                "error_keyfile_writes_disabled" to listOf("새", "v2", "키 파일", "PCV3", "대신", "기존", "복호화"),
                "prevent_screenshots_description" to listOf("스크린샷", "화면 녹화", "최근 앱"),
            ),
            "ar" to mapOf(
                "comments_plaintext_warning" to listOf("بيانات وصفية", "غير مشفرة", "سرية"),
                "force_decrypt_warning" to listOf("السلامة", "فك التشفير القسري", "دون التحقق", "تالف"),
                "error_auth_failed" to listOf("المصادقة", "كلمة المرور", "ملفات المفاتيح", "ترتيب"),
                "error_data_corrupted" to listOf("السلامة", "غير متحقق", "تالف"),
                "error_corrupt_header" to listOf("ترويسة", "تالفة"),
                "error_decrypt_retry_only" to listOf("فك التشفير القسري", "إلا في عمليات فك التشفير"),
                "deniability_note" to listOf("الإنكار المعقول", "البيانات الوصفية", "قبل فك التشفير", "غير معروفة"),
                "deniability_password_required" to listOf("الإنكار المعقول", "كلمة مرور غير فارغة"),
                "error_keyfile_writes_disabled" to listOf("v2", "الجديدة", "ملفات المفاتيح", "PCV3", "صراحة", "الموجودة"),
                "prevent_screenshots_description" to listOf("لقطات للشاشة", "تسجيلها", "التطبيقات الحديثة"),
            ),
            "ca" to mapOf(
                "comments_plaintext_warning" to listOf("metadades en text clar", "secrets"),
                "force_decrypt_warning" to listOf("integritat", "desxifratge forçat", "sense verificar", "malmès"),
                "error_auth_failed" to listOf("autenticació", "contrasenya", "fitxers de clau", "ordre"),
                "error_data_corrupted" to listOf("integritat", "malmès", "no s’ha verificat"),
                "error_corrupt_header" to listOf("capçalera", "malmesa"),
                "error_decrypt_retry_only" to listOf("només", "operació de desxifratge", "desxifratge forçat"),
                "deniability_note" to listOf("negació plausible", "metadades", "abans de desxifrar", "desconeixen"),
                "deniability_password_required" to listOf("negació plausible", "contrasenya no buida"),
                "error_keyfile_writes_disabled" to listOf("v2", "nous", "fitxers de clau", "PCV3", "explícitament", "existents"),
                "prevent_screenshots_description" to listOf("captures", "enregistraments de pantalla", "aplicacions recents"),
            ),
            "et" to mapOf(
                "comments_plaintext_warning" to listOf("krüpteerimata metaandmed", "salajast"),
                "force_decrypt_warning" to listOf("tervikluse kontroll", "sunddekrüpteerimisel", "kontrollimata", "kahjustatud"),
                "error_auth_failed" to listOf("autentimine", "parooli", "võtmefaile", "järjekorda"),
                "error_data_corrupted" to listOf("tervikluse kontroll", "kontrollimata", "kahjustatud"),
                "error_corrupt_header" to listOf("päis", "kahjustatud"),
                "error_decrypt_retry_only" to listOf("sunddekrüpteerimisega", "ainult dekrüpteerimistoiminguid"),
                "deniability_note" to listOf("eitatavuse", "päise metaandmete", "enne dekrüpteerimist", "teadmata"),
                "deniability_password_required" to listOf("eitatavus", "mittetühja parooli"),
                "error_keyfile_writes_disabled" to listOf("uute", "v2", "võtmefaile", "PCV3", "olemasolevaid", "dekrüpteerida"),
                "prevent_screenshots_description" to listOf("ekraanipiltide", "ekraani salvestamise", "hiljutiste rakenduste"),
            ),
            "fi" to mapOf(
                "comments_plaintext_warning" to listOf("selväkielisiä metatietoja", "älä", "salaisuuksia"),
                "force_decrypt_warning" to listOf("eheystarkistus", "pakotettu salauksen purku", "varmentamattoman", "vioittunut"),
                "error_auth_failed" to listOf("todennus", "salasana", "avaintiedostot", "järjestys"),
                "error_data_corrupted" to listOf("eheystarkistus", "varmentamaton", "vioittunut"),
                "error_corrupt_header" to listOf("otsake", "vaurioitunut"),
                "error_decrypt_retry_only" to listOf("vain salauksen purkua", "pakotetusti"),
                "deniability_note" to listOf("kiistettävyys", "metatietoja ei voi esikatsella", "ennen salauksen purkua", "tuntemattomia"),
                "deniability_password_required" to listOf("kiistettävyys", "salasanaa", "ei ole tyhjä"),
                "error_keyfile_writes_disabled" to listOf("uusissa v2", "ei voi käyttää avaintiedostoja", "PCV3", "aiemmin", "edelleen purkaa"),
                "prevent_screenshots_description" to listOf("kuvakaappaukset", "näytön tallennuksen", "viimeksi käytettyjen sovellusten"),
            ),
            "it" to mapOf(
                "comments_plaintext_warning" to listOf("metadati in chiaro", "non inserire", "segrete"),
                "force_decrypt_warning" to listOf("integrità", "forza decifratura", "non verificato", "danneggiato"),
                "error_auth_failed" to listOf("autenticazione", "password", "file chiave", "ordine"),
                "error_data_corrupted" to listOf("integrità", "non è verificato", "danneggiato"),
                "error_corrupt_header" to listOf("intestazione", "danneggiata"),
                "error_decrypt_retry_only" to listOf("solo", "operazioni di decifratura", "forza decifratura"),
                "deniability_note" to listOf("negabilità plausibile", "metadati", "prima della decifratura", "sconosciute"),
                "deniability_password_required" to listOf("negabilità plausibile", "password non vuota"),
                "error_keyfile_writes_disabled" to listOf("nuovi volumi v2", "non possono usare file chiave", "PCV3", "decifrare", "esistenti"),
                "prevent_screenshots_description" to listOf("screenshot", "registrazione dello schermo", "app recenti"),
            ),
            "pt-BR" to mapOf(
                "comments_plaintext_warning" to listOf("metadados em texto claro", "não inclua", "secretas"),
                "force_decrypt_warning" to listOf("integridade", "forçar descriptografia", "não verificado", "corrompido"),
                "error_auth_failed" to listOf("autenticação", "senha", "arquivos de chave", "ordem"),
                "error_data_corrupted" to listOf("integridade", "não foi verificado", "corrompido"),
                "error_corrupt_header" to listOf("cabeçalho", "danificado"),
                "error_decrypt_retry_only" to listOf("somente operações de descriptografia", "forçar descriptografia"),
                "deniability_note" to listOf("negação plausível", "não é possível visualizar", "metadados", "antes da descriptografia", "desconhecidas"),
                "deniability_password_required" to listOf("negação plausível", "senha não vazia"),
                "error_keyfile_writes_disabled" to listOf("novos volumes v2", "não podem usar arquivos de chave", "PCV3", "descriptografar", "existentes"),
                "prevent_screenshots_description" to listOf("capturas", "gravações de tela", "apps recentes"),
            ),
            "ja" to mapOf(
                "comments_plaintext_warning" to listOf("平文のメタデータ", "秘密情報を入力しない"),
                "force_decrypt_warning" to listOf("完全性", "強制復号", "未検証", "破損"),
                "error_auth_failed" to listOf("認証", "パスワード", "キーファイル", "順序"),
                "error_data_corrupted" to listOf("完全性", "未検証", "破損"),
                "error_corrupt_header" to listOf("ヘッダー", "破損"),
                "error_decrypt_retry_only" to listOf("強制復号", "再試行", "復号操作のみ"),
                "deniability_note" to listOf("否認可能性", "復号前", "メタデータ", "プレビューできない", "不明"),
                "deniability_password_required" to listOf("否認可能性", "空でないパスワード"),
                "error_keyfile_writes_disabled" to listOf("新しいv2", "キーファイルを使用できません", "PCV3", "既存", "引き続き復号"),
                "prevent_screenshots_description" to listOf("スクリーンショット", "画面録画", "最近使ったアプリ"),
            ),
            "pl" to mapOf(
                "comments_plaintext_warning" to listOf("metadane", "tekstem jawnym", "nie umieszczaj", "poufnych"),
                "force_decrypt_warning" to listOf("integralności", "wymuszone odszyfrowanie", "niezweryfikowany", "uszkodzony"),
                "error_auth_failed" to listOf("uwierzytelnianie", "hasło", "pliki klucza", "kolejność"),
                "error_data_corrupted" to listOf("integralności", "niezweryfikowany", "uszkodzony"),
                "error_corrupt_header" to listOf("nagłówek", "uszkodzony"),
                "error_decrypt_retry_only" to listOf("wymuszonym odszyfrowaniem", "tylko operacje odszyfrowywania"),
                "deniability_note" to listOf("wiarygodnego zaprzeczenia", "nie można wyświetlić", "metadanych", "przed odszyfrowaniem", "nieznane"),
                "deniability_password_required" to listOf("wiarygodnego zaprzeczenia", "niepustego hasła"),
                "error_keyfile_writes_disabled" to listOf("nowe woluminy v2", "nie mogą używać plików klucza", "PCV3", "istniejące", "nadal można odszyfrować"),
                "prevent_screenshots_description" to listOf("zrzuty ekranu", "nagrywanie ekranu", "ostatnio używanych aplikacji"),
            ),
            "uk" to mapOf(
                "comments_plaintext_warning" to listOf("метадані", "відкритим текстом", "не вказуйте", "конфіденційних"),
                "force_decrypt_warning" to listOf("цілісності", "примусове розшифрування", "неперевірений", "пошкоджений"),
                "error_auth_failed" to listOf("автентифікація", "пароль", "файли ключів", "порядок"),
                "error_data_corrupted" to listOf("цілісності", "не перевірено", "пошкоджений"),
                "error_corrupt_header" to listOf("заголовок", "пошкоджено"),
                "error_decrypt_retry_only" to listOf("примусове розшифрування", "лише для операцій розшифрування"),
                "deniability_note" to listOf("правдоподібного заперечення", "до розшифрування", "метаданих", "неможливий", "невідомі"),
                "deniability_password_required" to listOf("правдоподібного заперечення", "непорожній пароль"),
                "error_keyfile_writes_disabled" to listOf("нові томи v2", "не можуть використовувати файли ключів", "PCV3", "наявні томи", "надалі можна розшифрувати"),
                "prevent_screenshots_description" to listOf("знімки екрана", "запис екрана", "нещодавніх програм"),
            ),
            "tr" to mapOf(
                "comments_plaintext_warning" to listOf("açık metin", "meta veri", "gizli bilgi", "yazmayın"),
                "force_decrypt_warning" to listOf("bütünlük", "şifreyi zorla çöz", "doğrulanmamış", "bozuk"),
                "error_auth_failed" to listOf("kimlik doğrulama", "parola", "anahtar dosyaları", "sıralarını"),
                "error_data_corrupted" to listOf("bütünlük", "doğrulanmadı", "bozuk"),
                "error_corrupt_header" to listOf("üst bilgisi", "hasarlı"),
                "error_decrypt_retry_only" to listOf("şifreyi zorla çöz", "yalnızca şifre çözme"),
                "deniability_note" to listOf("makul inkâr", "şifre çözülmeden önce", "önizlenemez", "bilinmiyor"),
                "deniability_password_required" to listOf("makul inkâr", "parola boş olamaz"),
                "error_keyfile_writes_disabled" to listOf("yeni v2", "anahtar dosyaları kullanılamaz", "PCV3", "mevcut", "hâlâ çözülebilir"),
                "prevent_screenshots_description" to listOf("ekran görüntüsü", "ekran kaydını", "son uygulama"),
            ),
            "zh-Hant" to mapOf(
                "comments_plaintext_warning" to listOf("明文中繼資料", "請勿", "機密資訊"),
                "force_decrypt_warning" to listOf("完整性", "強制解密", "未經驗證", "損毀"),
                "error_auth_failed" to listOf("真偽驗證", "密碼", "金鑰檔", "順序"),
                "error_data_corrupted" to listOf("完整性", "未經驗證", "損毀"),
                "error_corrupt_header" to listOf("標頭", "損毀"),
                "error_decrypt_retry_only" to listOf("只有解密操作", "強制解密", "重試"),
                "deniability_note" to listOf("合理否認", "解密前", "無法預覽", "中繼資料", "不明"),
                "deniability_password_required" to listOf("合理否認", "密碼不可留空"),
                "error_keyfile_writes_disabled" to listOf("新的 v2", "無法使用金鑰檔", "PCV3", "現有容器", "仍可解密"),
                "prevent_screenshots_description" to listOf("螢幕截圖", "螢幕錄影", "最近使用的應用程式"),
            ),
            "nl" to mapOf(
                "comments_plaintext_warning" to listOf("metagegevens", "platte tekst", "geen geheimen"),
                "force_decrypt_warning" to listOf("integriteitscontrole", "ontsleuteling forceren", "niet-geverifieerde", "beschadigd"),
                "error_auth_failed" to listOf("authenticatie", "wachtwoord", "sleutelbestanden", "volgorde"),
                "error_data_corrupted" to listOf("integriteitscontrole", "niet geverifieerd", "beschadigd"),
                "error_corrupt_header" to listOf("header", "beschadigd"),
                "error_decrypt_retry_only" to listOf("alleen bij het ontsleutelen", "ontsleuteling forceren"),
                "deniability_note" to listOf("plausibele ontkenning", "metagegevens", "vóór het ontsleutelen", "niet zichtbaar", "onbekend"),
                "deniability_password_required" to listOf("plausibele ontkenning", "wachtwoord niet leeg"),
                "error_keyfile_writes_disabled" to listOf("nieuwe v2", "geen sleutelbestanden", "PCV3", "bestaande volumes", "nog steeds ontsleutelen"),
                "prevent_screenshots_description" to listOf("schermafbeeldingen", "schermopnamen", "recente apps"),
            ),
            "id" to mapOf(
                "comments_plaintext_warning" to listOf("metadata", "teks biasa", "jangan masukkan", "rahasia"),
                "force_decrypt_warning" to listOf("integritas", "dekripsi paksa", "belum diverifikasi", "rusak"),
                "error_auth_failed" to listOf("autentikasi", "kata sandi", "berkas kunci", "urutan"),
                "error_data_corrupted" to listOf("integritas", "belum diverifikasi", "rusak"),
                "error_corrupt_header" to listOf("header", "rusak"),
                "error_decrypt_retry_only" to listOf("hanya operasi dekripsi", "dekripsi paksa"),
                "deniability_note" to listOf("penyangkalan", "metadata", "tidak dapat dipratinjau", "sebelum dekripsi", "tidak diketahui"),
                "deniability_password_required" to listOf("penyangkalan", "kata sandi tidak boleh kosong"),
                "error_keyfile_writes_disabled" to listOf("v2 baru", "tidak dapat menggunakan berkas kunci", "PCV3", "volume lama", "tetap dapat didekripsi"),
                "prevent_screenshots_description" to listOf("tangkapan layar", "perekaman layar", "aplikasi terbaru"),
            ),
            "fa" to mapOf(
                "comments_plaintext_warning" to listOf("فراداده", "متن آشکار", "محرمانه", "وارد نکنید"),
                "force_decrypt_warning" to listOf("یکپارچگی", "رمزگشایی اجباری", "تأییدنشده", "آسیب"),
                "error_auth_failed" to listOf("تأیید اصالت", "گذرواژه", "فایل‌های کلید", "ترتیب"),
                "error_data_corrupted" to listOf("یکپارچگی", "تأییدنشده", "آسیب"),
                "error_corrupt_header" to listOf("سرآیند", "آسیب"),
                "error_decrypt_retry_only" to listOf("فقط عملیات رمزگشایی", "رمزگشایی اجباری"),
                "deniability_note" to listOf("انکارپذیری", "پیش‌نمایش", "فراداده", "پیش از رمزگشایی", "ممکن نیست", "نامعلوم"),
                "deniability_password_required" to listOf("انکارپذیری", "گذرواژه نباید خالی"),
                "error_keyfile_writes_disabled" to listOf("جدید v2", "نمی‌توانند از فایل کلید", "PCV3", "موجود", "قابل رمزگشایی"),
                "prevent_screenshots_description" to listOf("تصویر صفحه", "ضبط صفحه", "برنامه‌های اخیر"),
            ),
            "he" to mapOf(
                "comments_plaintext_warning" to listOf("נתוני מטא", "בטקסט גלוי", "אין להזין", "סודי"),
                "force_decrypt_warning" to listOf("השלמות", "פענוח כפוי", "לא מאומת", "פגום"),
                "error_auth_failed" to listOf("האימות", "הסיסמה", "קובצי המפתח", "סדר"),
                "error_data_corrupted" to listOf("השלמות", "אינו מאומת", "פגום"),
                "error_corrupt_header" to listOf("כותרת", "פגומה"),
                "error_decrypt_retry_only" to listOf("רק פעולות פענוח", "פענוח כפוי"),
                "deniability_note" to listOf("הכחשה סבירה", "לא ניתן לצפות מראש", "נתוני המטא", "לפני הפענוח", "אינן ידועות"),
                "deniability_password_required" to listOf("הכחשה סבירה", "הסיסמה אינה יכולה להיות ריקה"),
                "error_keyfile_writes_disabled" to listOf("חדשים בפורמט v2", "אינם יכולים להשתמש", "קובצי מפתח", "PCV3", "עדיין ניתן לפענח", "קיימים"),
                "prevent_screenshots_description" to listOf("צילומי מסך", "הקלטת מסך", "היישומים האחרונים"),
            ),
            "pt-PT" to mapOf(
                "comments_plaintext_warning" to listOf("metadados em texto simples", "não introduza", "secretas"),
                "force_decrypt_warning" to listOf("integridade", "forçar decifragem", "não verificado", "danificado"),
                "error_auth_failed" to listOf("autenticação", "palavra-passe", "ficheiros de chave", "ordem"),
                "error_data_corrupted" to listOf("integridade", "não foi verificado", "danificado"),
                "error_corrupt_header" to listOf("cabeçalho", "danificado"),
                "error_decrypt_retry_only" to listOf("só é possível", "forçar decifragem", "operações de decifragem"),
                "deniability_note" to listOf("negação plausível", "não é possível pré-visualizar", "metadados", "antes da decifragem", "desconhecidas"),
                "deniability_password_required" to listOf("negação plausível", "palavra-passe não pode estar vazia"),
                "error_keyfile_writes_disabled" to listOf("novos volumes v2", "não podem utilizar ficheiros de chave", "PCV3", "decifrar", "existentes"),
                "prevent_screenshots_description" to listOf("capturas", "gravações de ecrã", "aplicações recentes"),
            ),
            "vi" to mapOf(
                "comments_plaintext_warning" to listOf("siêu dữ liệu", "văn bản rõ", "không nhập", "bí mật"),
                "force_decrypt_warning" to listOf("toàn vẹn", "buộc giải mã", "chưa được xác minh", "hỏng"),
                "error_auth_failed" to listOf("xác thực", "mật khẩu", "tệp khóa", "thứ tự"),
                "error_data_corrupted" to listOf("toàn vẹn", "chưa được xác minh", "hỏng"),
                "error_corrupt_header" to listOf("phần đầu", "hỏng"),
                "error_decrypt_retry_only" to listOf("chỉ có thể", "buộc giải mã", "thao tác giải mã"),
                "deniability_note" to listOf("chối bỏ hợp lý", "không thể xem trước", "siêu dữ liệu", "chưa giải mã", "chưa xác định"),
                "deniability_password_required" to listOf("chối bỏ hợp lý", "mật khẩu không được để trống"),
                "error_keyfile_writes_disabled" to listOf("v2 mới", "không thể dùng tệp khóa", "PCV3", "vẫn có thể giải mã", "hiện có"),
                "prevent_screenshots_description" to listOf("chụp", "quay màn hình", "ứng dụng gần đây"),
            ),
            "cs" to mapOf(
                "comments_plaintext_warning" to listOf("metadata", "otevřeném textu", "neuvádějte", "tajné"),
                "force_decrypt_warning" to listOf("integrity", "vynucené dešifrování", "neověřený", "poškozený"),
                "error_auth_failed" to listOf("ověření pravosti", "heslo", "soubory klíče", "pořadí"),
                "error_data_corrupted" to listOf("integrity", "neověřený", "poškozený"),
                "error_corrupt_header" to listOf("hlavička", "poškozená"),
                "error_decrypt_retry_only" to listOf("vynuceným dešifrováním", "pouze dešifrování"),
                "deniability_note" to listOf("věrohodného popření", "před dešifrováním", "nelze zobrazit náhled", "metadat", "nejsou známá"),
                "deniability_password_required" to listOf("věrohodné popření", "neprázdné heslo"),
                "error_keyfile_writes_disabled" to listOf("nové svazky v2", "nemohou používat soubory klíče", "PCV3", "stávající", "nadále dešifrovat"),
                "prevent_screenshots_description" to listOf("snímky obrazovky", "záznam obrazovky", "nedávných aplikací"),
            ),
            "sv" to mapOf(
                "comments_plaintext_warning" to listOf("metadata", "klartext", "inga hemligheter"),
                "force_decrypt_warning" to listOf("integritetskontrollen", "framtvingad dekryptering", "overifierade", "skadade"),
                "error_auth_failed" to listOf("autentiseringen", "lösenordet", "nyckelfilerna", "ordning"),
                "error_data_corrupted" to listOf("integritetskontrollen", "overifierade", "skadade"),
                "error_corrupt_header" to listOf("huvud", "skadat"),
                "error_decrypt_retry_only" to listOf("bara dekrypteringsåtgärder", "framtvingad dekryptering"),
                "deniability_note" to listOf("trovärdigt förnekande", "inte att förhandsvisa", "metadata", "före dekryptering", "okända"),
                "deniability_password_required" to listOf("trovärdigt förnekande", "lösenord", "inte är tomt"),
                "error_keyfile_writes_disabled" to listOf("nya v2", "kan inte använda nyckelfiler", "PCV3", "befintliga", "fortfarande dekrypteras"),
                "prevent_screenshots_description" to listOf("skärmbilder", "skärminspelning", "senaste apparna"),
            ),
            "ro" to mapOf(
                "comments_plaintext_warning" to listOf("metadate în clar", "nu introduce", "secrete"),
                "force_decrypt_warning" to listOf("integrității", "decriptarea forțată", "neverificat", "deteriorat"),
                "error_auth_failed" to listOf("autentificarea", "parola", "fișierele-cheie", "ordinea"),
                "error_data_corrupted" to listOf("integrității", "neverificat", "deteriorat"),
                "error_corrupt_header" to listOf("antetul", "deteriorat"),
                "error_decrypt_retry_only" to listOf("doar operațiile de decriptare", "decriptare forțată"),
                "deniability_note" to listOf("negare plauzibilă", "metadatele", "nu pot fi previzualizate", "înainte de decriptare", "necunoscute"),
                "deniability_password_required" to listOf("negarea plauzibilă", "parolă", "nu este goală"),
                "error_keyfile_writes_disabled" to listOf("noi v2", "nu pot folosi fișiere-cheie", "PCV3", "existente", "decriptate în continuare"),
                "prevent_screenshots_description" to listOf("capturile de ecran", "înregistrarea ecranului", "aplicațiilor recente"),
            ),
            "th" to mapOf(
                "comments_plaintext_warning" to listOf("ข้อมูลกำกับ", "ไม่เข้ารหัส", "อย่าใส่ข้อมูลลับ"),
                "force_decrypt_warning" to listOf("ความสมบูรณ์", "บังคับถอดรหัส", "ยังไม่ได้ตรวจสอบ", "เสียหาย"),
                "error_auth_failed" to listOf("ความแท้จริง", "รหัสผ่าน", "ไฟล์กุญแจ", "ลำดับ"),
                "error_data_corrupted" to listOf("ความสมบูรณ์", "ยังไม่ได้รับการตรวจสอบ", "เสียหาย"),
                "error_corrupt_header" to listOf("ส่วนหัว", "เสียหาย"),
                "error_decrypt_retry_only" to listOf("บังคับถอดรหัส", "เฉพาะการถอดรหัส"),
                "deniability_note" to listOf("ปฏิเสธได้อย่างสมเหตุสมผล", "ไม่สามารถดูตัวอย่าง", "ข้อมูลกำกับ", "ก่อนถอดรหัส", "ไม่ทราบ"),
                "deniability_password_required" to listOf("ปฏิเสธได้อย่างสมเหตุสมผล", "รหัสผ่านที่ไม่ว่าง"),
                "error_keyfile_writes_disabled" to listOf("v2 ใหม่", "ใช้ไฟล์กุญแจไม่ได้", "PCV3", "ยังถอดรหัส", "เดิม"),
                "prevent_screenshots_description" to listOf("จับภาพ", "บันทึกวิดีโอหน้าจอ", "แอปล่าสุด"),
            ),
            "bn" to mapOf(
                "comments_plaintext_warning" to listOf("পাঠযোগ্য মেটাডেটা", "গোপন তথ্য", "লিখবেন না"),
                "force_decrypt_warning" to listOf("অখণ্ডতা", "জোর করে ডিক্রিপ্ট", "যাচাই না করা", "ক্ষতিগ্রস্ত"),
                "error_auth_failed" to listOf("প্রামাণিকতা", "পাসওয়ার্ড", "কী ফাইল", "ক্রম"),
                "error_data_corrupted" to listOf("অখণ্ডতা", "যাচাই করা হয়নি", "ক্ষতিগ্রস্ত"),
                "error_corrupt_header" to listOf("হেডার", "ক্ষতিগ্রস্ত"),
                "error_decrypt_retry_only" to listOf("শুধু ডিক্রিপশনের", "জোর করে ডিক্রিপ্ট"),
                "deniability_note" to listOf("অস্বীকারযোগ্যতা", "ডিক্রিপ্ট করার আগে", "মেটাডেটা", "প্রিভিউ দেখা যায় না", "অজানা"),
                "deniability_password_required" to listOf("অস্বীকারযোগ্যতা", "পাসওয়ার্ড ফাঁকা রাখা যায় না"),
                "error_keyfile_writes_disabled" to listOf("নতুন v2", "কী ফাইল ব্যবহার করা যায় না", "PCV3", "পুরোনো ভলিউম", "এখনও ডিক্রিপ্ট"),
                "prevent_screenshots_description" to listOf("স্ক্রিনশট", "স্ক্রিন রেকর্ডিং", "সাম্প্রতিক অ্যাপ"),
            ),
        )
        private val deniabilityResourceNames = listOf(
            "comments_not_readable",
            "comments_encrypted",
            "comments_switch_warning",
            "comments_stay_d1",
            "comments_clear_switch",
            "deniability",
            "deniability_status",
            "deniability_note",
            "deniability_password_required",
            "status_adding_plausible_deniability",
            "status_removing_deniability_protection",
            "status_adding_deniability_rate",
            "status_removing_deniability_rate",
        )
        private val securityForbiddenDeniabilityTerms = mapOf(
            "ru" to listOf("аноним", "невидим", "скрытый режим"),
            "de" to listOf("anonym", "unsichtbar", "unentdeck", "versteckt", "verborgen"),
            "fr" to listOf("anonym", "invisible", "indétect", "caché"),
            "es" to listOf("anón", "invisible", "indetect", "ocult"),
            "zh-Hans" to listOf("匿名", "隐身", "不可检测", "隐藏模式"),
            "hi" to listOf("गुमनाम", "अदृश्य"),
            "ko" to listOf("익명", "보이지 않", "탐지할 수 없", "숨김 모드", "부인 방지"),
            "ar" to listOf("مجهول الهوية", "غير مرئي", "غير قابل للكشف", "وضع مخفي"),
            "ca" to listOf("anònim", "invisible", "indetectable", "mode ocult"),
            "et" to listOf("anonüüm", "nähtamatu", "tuvastamatu", "peidetud režiim"),
            "fi" to listOf("anonyym", "näkymätön", "havaitsematon", "piilotettu tila"),
            "it" to listOf("anonim", "invisibile", "non rilevabile", "modalità nascosta"),
            "pt-BR" to listOf("anonimato", "invisível", "indetectável", "modo oculto"),
            "ja" to listOf("匿名", "不可視", "検出不能", "隠しモード"),
            "pl" to listOf("anonimow", "niewidocz", "niewykrywal", "tryb ukryty"),
            "uk" to listOf("анонім", "невидим", "неможливо виявити", "прихований режим"),
            "tr" to listOf("anonim", "görünmez", "tespit edilemez", "gizli mod"),
            "zh-Hant" to listOf("匿名", "隱形", "無法偵測", "隱藏模式"),
            "nl" to listOf("anoniem", "onzichtbaar", "ondetecteerbaar", "verborgen modus"),
            "id" to listOf("anonim", "tidak terlihat", "tidak terdeteksi", "mode tersembunyi"),
            "fa" to listOf("ناشناس", "نامرئی", "شناسایی‌ناپذیر", "حالت مخفی"),
            "he" to listOf("אנונימ", "בלתי נראה", "בלתי ניתן לזיהוי", "מצב מוסתר"),
            "pt-PT" to listOf("anonimato", "invisível", "indetetável", "modo oculto"),
            "vi" to listOf("ẩn danh", "vô hình", "không thể phát hiện", "chế độ ẩn"),
            "cs" to listOf("anonym", "neviditeln", "nezjistiteln", "skrytý režim"),
            "sv" to listOf("anonym", "osynlig", "omöjlig att upptäcka", "dolt läge"),
            "ro" to listOf("anonim", "invizibil", "nedetectabil", "mod ascuns"),
            "th" to listOf("ไม่ระบุตัวตน", "ล่องหน", "ตรวจจับไม่ได้", "โหมดซ่อน"),
            "bn" to listOf("বেনামী", "অদৃশ্য", "শনাক্ত করা অসম্ভব", "গোপন মোড"),
        )
        private val securityForbiddenForceTerms = mapOf(
            "ru" to listOf("безопас", "исправлен", "восстановлен"),
            "de" to listOf("sicher", "repariert", "wiederhergestellt"),
            "fr" to listOf("sûre", "réparée", "récupérée"),
            "es" to listOf("segura", "reparada", "recuperada"),
            "zh-Hans" to listOf("安全", "修复", "恢复"),
            "hi" to listOf("सुरक्षित", "मरम्मत", "रिकवर"),
            "ko" to listOf("안전", "수리", "복구"),
            "ar" to listOf("ناتج آمن", "تم إصلاحه", "تم استرداده"),
            "ca" to listOf("resultat segur", "reparat", "recuperat"),
            "et" to listOf("turvaline", "parandatud", "taastatud"),
            "fi" to listOf("turvallinen", "korjattu", "palautettu"),
            "it" to listOf("risultato sicuro", "riparato", "recuperato"),
            "pt-BR" to listOf("resultado seguro", "reparado", "recuperado"),
            "ja" to listOf("安全な出力", "修復済み", "復旧済み"),
            "pl" to listOf("bezpieczny wynik", "naprawion", "odzyskano"),
            "uk" to listOf("безпечний результат", "виправлено", "відновлено"),
            "tr" to listOf("güvenli çıktı", "onarıldı", "kurtarıldı"),
            "zh-Hant" to listOf("安全的輸出", "已修復", "已復原"),
            "nl" to listOf("veilige uitvoer", "gerepareerd", "hersteld"),
            "id" to listOf("hasil aman", "telah diperbaiki", "berhasil dipulihkan"),
            "fa" to listOf("خروجی ایمن", "ترمیم‌شده", "بازیابی‌شده"),
            "he" to listOf("פלט בטוח", "תוקן", "שוחזר"),
            "pt-PT" to listOf("resultado seguro", "reparado", "recuperado"),
            "vi" to listOf("đầu ra an toàn", "đã sửa chữa", "đã khôi phục"),
            "cs" to listOf("bezpečný výstup", "opravený", "obnoveno"),
            "sv" to listOf("säkra utdata", "reparerad", "återställd"),
            "ro" to listOf("rezultat sigur", "reparat", "recuperat"),
            "th" to listOf("ผลลัพธ์ปลอดภัย", "ซ่อมแซมแล้ว", "กู้คืนแล้ว"),
            "bn" to listOf("নিরাপদ আউটপুট", "মেরামত", "পুনরুদ্ধার"),
        )
        private val catalogForbiddenTerms = mapOf(
            "zh-Hans" to listOf("密碼", "金鑰", "資料夾", "標頭", "覆蓋", "輸出", "檔案", "設定", "錯誤", "驗證"),
            "hi" to listOf("फाइल", "फोल्डर", "कूटबद्ध", "विकूट", "कूटलेखन"),
        )
        private val splitVolumeRequiredTerms = mapOf(
            "ru" to listOf("Android", "не поддерж", "объедин"),
            "de" to listOf("Android", "nicht unterstützt", "zusammen"),
            "fr" to listOf("Android", "pas pris en charge", "recombin"),
            "es" to listOf("Android", "no se admiten", "Recombine", "equipo"),
            "zh-Hans" to listOf("Android", "不支持", "合并"),
            "hi" to listOf("Android", "समर्थित नहीं", "फिर से जोड़ें"),
            "ko" to listOf("Android", "지원하지", "다시 결합"),
            "ar" to listOf("Android", "لا يدعم", "تجميع"),
            "ca" to listOf("Android", "no admet", "unir les parts", "ordinador"),
            "et" to listOf("Android", "ei toeta", "ühenda", "arvutis"),
            "fi" to listOf("Android", "ei tue", "yhdistä osat", "tietokoneella"),
            "it" to listOf("Android", "non supporta", "riunire", "computer"),
            "pt-BR" to listOf("Android", "não oferece suporte", "reúna as partes", "computador"),
            "ja" to listOf("Android", "対応していません", "パソコン", "結合"),
            "pl" to listOf("Android", "nie obsługuje", "połącz części", "na komputerze"),
            "uk" to listOf("Android", "не підтримує", "об’єднайте частини", "комп’ютері"),
            "tr" to listOf("Android", "desteklemiyor", "bilgisayar", "parçaları birleştirin"),
            "zh-Hant" to listOf("Android", "不支援", "電腦", "合併"),
            "nl" to listOf("Android", "ondersteunt geen", "voeg de delen", "samen", "computer"),
            "id" to listOf("Android", "tidak didukung", "gabungkan", "komputer"),
            "fa" to listOf("Android", "پشتیبانی نمی‌کند", "رایانه", "متصل"),
            "he" to listOf("Android", "אין תמיכה", "לאחד", "במחשב"),
            "pt-PT" to listOf("Android", "não suporta", "junte as partes", "computador"),
            "vi" to listOf("Android", "không hỗ trợ", "ghép", "máy tính"),
            "cs" to listOf("Android", "nepodporuje", "spojte části", "počítači"),
            "sv" to listOf("Android", "stöder inte", "sammanfoga", "datorn"),
            "ro" to listOf("Android", "nu acceptă", "reunește", "computer"),
            "th" to listOf("Android", "ไม่รองรับ", "รวมส่วน", "คอมพิวเตอร์"),
            "bn" to listOf("Android", "সমর্থিত নয়", "কম্পিউটারে", "জোড়া দিন"),
        )
        private val modelReviewCorrectionGuards = mapOf(
            "ru" to mapOf(
                "comments_not_readable" to ReviewCorrectionGuard(
                    requiredFragments = listOf("предварительный просмотр", "недоступен"),
                    forbiddenFragments = listOf("комментарии нельзя просмотреть"),
                ),
            ),
            "de" to mapOf(
                "comments_not_readable" to ReviewCorrectionGuard(
                    requiredFragments = listOf("keine Vorschau"),
                    forbiddenFragments = listOf("nicht angezeigt werden"),
                ),
                "status_starting" to ReviewCorrectionGuard(
                    requiredFragments = listOf("gestartet"),
                    forbiddenFragments = listOf("Start…"),
                ),
            ),
            "es" to mapOf(
                "comments_plaintext_warning" to ReviewCorrectionGuard(
                    requiredFragments = listOf("texto claro"),
                    forbiddenFragments = listOf("texto plano"),
                ),
                "error_split_volume_not_supported" to ReviewCorrectionGuard(
                    requiredFragments = listOf("no se admiten", "equipo"),
                    forbiddenFragments = listOf("no son compatibles", "ordenador"),
                ),
            ),
            "zh-Hans" to mapOf(
                "pcv3_consent_body" to ReviewCorrectionGuard(
                    requiredFragments = listOf("未经认证的字节"),
                    forbiddenFragments = listOf("身份验证"),
                ),
                "legacy_v1_security_warning" to ReviewCorrectionGuard(
                    requiredFragments = listOf("备注"),
                    forbiddenFragments = listOf("注释"),
                ),
                "require_this_order" to ReviewCorrectionGuard(
                    requiredFragments = listOf("顺序", "使用"),
                    forbiddenFragments = emptyList(),
                ),
            ),
            "hi" to mapOf(
                "status_verifying_integrity" to ReviewCorrectionGuard(
                    requiredFragments = listOf("2 में से", "चरण 1"),
                    forbiddenFragments = listOf("चरण 1 में से 2"),
                ),
                "status_removing_deniability_protection" to ReviewCorrectionGuard(
                    requiredFragments = listOf("इनकार की सुरक्षा"),
                    forbiddenFragments = listOf("इनकार सुरक्षा"),
                ),
            ),
            "ko" to mapOf(
                "legacy_v1_security_warning" to ReviewCorrectionGuard(
                    requiredFragments = listOf("메모"),
                    forbiddenFragments = listOf("주석"),
                ),
                "status_adding_plausible_deniability" to ReviewCorrectionGuard(
                    requiredFragments = listOf("그럴듯한 부인 가능성"),
                    forbiddenFragments = listOf("합리적 부인 가능성"),
                ),
                "privacy_security" to ReviewCorrectionGuard(
                    requiredFragments = listOf("개인정보 보호 및 보안"),
                    forbiddenFragments = listOf("&"),
                ),
            ),
        )
        private val highRiskResourceNames = setOf(
            "comments_encrypted",
            "comments_switch_warning",
            "comments_stay_d1",
            "comments_clear_switch",
            "authentication_error",
            "error_auth_failed",
            "data_corruption_detected",
            "error_data_corrupted",
            "error_corrupt_header",
            "force_decrypt",
            "force_decrypt_warning",
            "verify_first",
            "status_verifying_integrity",
            "status_mac_verification_failed_continuing",
            "status_integrity_verified_decrypting",
            "comments_plaintext_warning",
            "deniability_note",
            "discard_output",
            "error_delete_failed",
            "error_insufficient_storage",
            "error_reason_insufficient_storage",
            "cancel",
            "operation_cancelled",
            "operation_cancelled_message",
            "status_cancelled",
            "retry",
            "error_decrypt_retry_only",
            "error_operation_data_unavailable",
            "keyfiles_required_warning",
            "keyfile_order_matters",
            "require_this_order",
            "deniability_password_required",
            "error_keyfile_writes_disabled",
            "pcv3_output_saved_title",
            "pcv3_output_saved_body",
            "pcv3_output_saved_cleanup_title",
            "pcv3_output_saved_cleanup_body",
            "pcv3_output_save_failed_title",
            "pcv3_output_save_failed_body",
            "pcv3_output_save_failed_cleanup_title",
            "pcv3_output_save_failed_cleanup_body",
            "pcv3_output_discarded_title",
            "pcv3_output_discarded_body",
            "pcv3_output_discard_cleanup_title",
            "pcv3_output_discard_cleanup_body",
            "pcv3_output_expired_title",
            "pcv3_output_expired_body",
            "pcv3_output_unknown_title",
            "pcv3_output_unknown_body",
        )
        private val intentionallyInvariantHighRiskResources = emptySet<String>()
        private val invariantTechnicalTokens = listOf(
            "MiB",
            "ETA",
            "MAC",
            "Android",
            "Reed-Solomon",
            "ZIP",
            "PCV3",
            "D1",
        )
        private val literalPercent = Regex("""%%""")
        private val literalDigits = Regex("""\d+""")
        private val technicalExtension = Regex("""(?<![\w.])\.[A-Za-z0-9][A-Za-z0-9_-]*""")
        private val rateStatusResourceNames = listOf(
            "status_compressing_rate",
            "status_encrypting_rate",
            "status_splitting_rate",
            "status_recombining_rate",
            "status_verifying_rate",
            "status_decrypting_rate",
            "status_repairing_rate",
            "status_unpacking_rate",
            "status_adding_deniability_rate",
            "status_removing_deniability_rate",
        )
        private val requiredRendererStrings = listOf(
            "fgs_working",
            "status_starting",
            "status_completed",
            "status_cancelled",
            "status_error",
            "status_compressing_files",
            "status_generating_values",
            "status_deriving_key",
            "status_reading_keyfiles",
            "status_calculating_values",
            "status_writing_values",
            "status_splitting",
            "status_recombining_chunks",
            "status_reading_values",
            "status_duplicate_keyfiles_warning",
            "status_verifying_integrity",
            "status_mac_verification_failed_continuing",
            "status_repairing_verifying",
            "status_integrity_verified_decrypting",
            "status_comparing_values",
            "status_unzipping",
            "status_adding_plausible_deniability",
            "status_removing_deniability_protection",
            "progress_percent",
        ) + rateStatusResourceNames + listOf(
            "pcv3_output_saved_title",
            "pcv3_output_saved_body",
            "pcv3_output_saved_cleanup_title",
            "pcv3_output_saved_cleanup_body",
            "pcv3_output_save_failed_title",
            "pcv3_output_save_failed_body",
            "pcv3_output_save_failed_cleanup_title",
            "pcv3_output_save_failed_cleanup_body",
            "pcv3_output_discarded_title",
            "pcv3_output_discarded_body",
            "pcv3_output_discard_cleanup_title",
            "pcv3_output_discard_cleanup_body",
            "pcv3_output_expired_title",
            "pcv3_output_expired_body",
            "pcv3_output_unknown_title",
            "pcv3_output_unknown_body",
            "pcv3_output_saved_close",
            "pcv3_output_save_failed_close",
            "pcv3_output_discarded_close",
            "pcv3_output_expired_close",
            "pcv3_output_unknown_close",
            "pcv3_save_decrypted_output",
            "pcv3_save_recovery_artifact",
            "pcv3_inspect_recovery_artifact",
            "pcv3_discard_artifact_title",
            "pcv3_discard_artifact_body",
            "pcv3_discard_recovery_artifact",
            "pcv3_keep_recovery_artifact",
            "pcv3_artifact_details_title",
            "pcv3_artifact_details_close",
            "pcv3_artifact_loading",
            "pcv3_artifact_load_failed",
            "pcv3_artifact_no_ranges",
            "pcv3_artifact_kind",
            "pcv3_artifact_kind_partial",
            "pcv3_artifact_kind_unverified_forensic",
            "pcv3_artifact_role",
            "pcv3_artifact_role_none",
            "pcv3_artifact_plaintext_length",
            "pcv3_artifact_final_status",
            "pcv3_artifact_verified_count",
            "pcv3_artifact_unverified_count",
            "pcv3_artifact_missing_count",
            "pcv3_artifact_status_verified",
            "pcv3_artifact_status_unverified",
            "pcv3_artifact_status_missing",
            "pcv3_artifact_row",
            "pcv3_artifact_previous_page",
            "pcv3_artifact_next_page",
        )
        private val requiredRendererPlurals = listOf("progress_item_count")
        private val requiredErrorBoundaryStrings = listOf(
            "error_auth_failed",
            "error_data_corrupted",
            "error_corrupt_header",
            "error_file_not_found",
            "error_operation_failed",
            "error_reason_permission_denied",
            "error_reason_file_not_found",
            "error_reason_insufficient_storage",
            "error_reason_io",
            "error_reason_unknown",
            "operation_cancelled",
            "error_read_folder_failed",
            "error_copy_files_failed",
        )
        private val exactStringFormatContracts =
            rateStatusResourceNames.associateWith { listOf("%1\$.2f", "%2\$s") } + mapOf(
                "progress_percent" to listOf("%1\$.2f"),
                "error_read_folder_failed" to listOf("%1\$s"),
                "error_copy_files_failed" to listOf("%1\$s"),
                "error_split_volume_not_supported" to listOf("%1\$s"),
                "error_insufficient_storage" to listOf("%1\$.2f", "%2\$.2f"),
                "pcv3_artifact_kind" to listOf("%1\$s"),
                "pcv3_artifact_role" to listOf("%1\$s"),
                "pcv3_artifact_plaintext_length" to listOf("%1\$s"),
                "pcv3_artifact_final_status" to listOf("%1\$s"),
                "pcv3_artifact_verified_count" to listOf("%1\$s"),
                "pcv3_artifact_unverified_count" to listOf("%1\$s"),
                "pcv3_artifact_missing_count" to listOf("%1\$s"),
                "pcv3_artifact_row" to listOf("%1\$s", "%2\$s", "%3\$s", "%4\$s"),
            )
        private val exactPluralFormatContracts = mapOf(
            "progress_item_count" to listOf("%1\$d", "%2\$d"),
        )
        private val formatSpecifiers =
            Regex("""%(?!%)(?!n)(\d+\$)?[-#+ 0,(<]*\d*(?:\.\d+)?[a-zA-Z]""")
        private val disallowedAuthenticationWords =
            Regex("""\b(account|login|log in|sign in|signin|authorization|authorize|authorized)\b""")
        private val disallowedRussianAuthenticationWords =
            Regex("""(?iuU)\b(аккаунт|уч[её]тн\p{L}*|логин|вход|авторизац\p{L}*)\b""")
        private val rawFilenameExtension =
            Regex("""\.(pcv|zip|bin|incomplete)\b""", RegexOption.IGNORE_CASE)
    }
}

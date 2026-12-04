import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Properties;

// Read the effective properties with the same parser as the Gradle wrapper.
class VerifyGradleDistribution {
    public static void main(String[] args) throws Exception {
        if (args.length > 1) {
            throw new IllegalArgumentException("Usage: java VerifyGradleDistribution.java [gradle-wrapper.properties]");
        }
        Path path = Path.of(args.length == 0 ? "android/gradle/wrapper/gradle-wrapper.properties" : args[0]);
        Properties properties = new Properties();
        try (var input = Files.newInputStream(path)) {
            properties.load(input);
        }
        String url = properties.getProperty("distributionUrl", "");
        String pinned = properties.getProperty("distributionSha256Sum", "");
        if (!url.matches("https://services\\.gradle\\.org/distributions/gradle-[0-9]+\\.[0-9]+(?:\\.[0-9]+)?-bin\\.zip") ||
                !pinned.matches("[0-9a-f]{64}") || !Boolean.parseBoolean(properties.getProperty("validateDistributionUrl"))) {
            throw new IllegalArgumentException("Expected a stable official Gradle binary distribution, a SHA-256 pin and URL validation");
        }

        var client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NORMAL).build();
        var request = HttpRequest.newBuilder(URI.create(url + ".sha256")).timeout(Duration.ofSeconds(30)).GET().build();
        var response = client.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            throw new IOException("Gradle checksum request returned HTTP " + response.statusCode());
        }
        if (!pinned.equals(response.body().strip())) {
            throw new IllegalStateException("Pinned distributionSha256Sum differs from Gradle's published checksum for " + url);
        }
        System.out.println("Verified Gradle distribution checksum for " + url);
    }
}

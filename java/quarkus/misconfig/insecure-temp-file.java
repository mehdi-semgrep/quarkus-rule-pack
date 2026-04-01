import java.io.File;
import java.nio.file.Files;
import javax.ws.rs.Path;
import javax.ws.rs.POST;
import javax.ws.rs.QueryParam;

// === Vulnerable cases ===

// 1. File.createTempFile() in endpoint
@Path("/v1")
class VulnCreateTempFile {
    @POST
    public Object upload(@QueryParam("name") String name) {
        // ruleid: insecure-temp-file
        File tmp = File.createTempFile("upload", ".tmp");
        return null;
    }
}

// 2. File.createTempFile() with prefix/suffix
@Path("/v2")
class VulnCreateTempFileParams {
    @POST
    public Object process(@QueryParam("data") String data) {
        // ruleid: insecure-temp-file
        File tmp = File.createTempFile("data", ".csv", null);
        return null;
    }
}

// 3. File.createTempFile() in utility class
class VulnUtilTempFile {
    public File getTempFile() {
        // ruleid: insecure-temp-file
        return File.createTempFile("report", ".pdf");
    }
}

// === Safe cases ===

// 4. Files.createTempFile() (NIO secure version)
@Path("/s1")
class SafeNioTempFile {
    @POST
    public Object upload(@QueryParam("name") String name) {
        // ok: insecure-temp-file
        java.nio.file.Path tmp = Files.createTempFile("upload", ".tmp");
        return null;
    }
}

// 5. Files.createTempDirectory() (NIO secure version)
@Path("/s2")
class SafeNioTempDir {
    @POST
    public Object process(@QueryParam("data") String data) {
        // ok: insecure-temp-file
        java.nio.file.Path tmpDir = Files.createTempDirectory("work");
        return null;
    }
}

// 6. Non-temp file creation
class SafeRegularFile {
    public void doStuff() {
        // ok: insecure-temp-file
        File f = new File("/data/output.txt");
    }
}

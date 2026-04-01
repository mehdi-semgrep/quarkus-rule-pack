import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.QueryParam;
import javax.ws.rs.core.Response;
import org.jboss.resteasy.reactive.RestQuery;
import io.vertx.ext.web.RoutingContext;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Paths;

// === Vulnerable cases ===

// 1. @QueryParam -> new File()
@Path("/v1")
class VulnQueryParamFile {
    @GET
    public Response download(@QueryParam("path") String path) {
        // ruleid: path-traversal
        File f = new File(path);
        return null;
    }
}

// 2. @RestQuery -> Path.of()
@Path("/v2")
class VulnRestQueryPath {
    @GET
    public Response read(@RestQuery String filename) {
        // ruleid: path-traversal
        java.nio.file.Path p = java.nio.file.Path.of(filename);
        return null;
    }
}

// 3. RoutingContext -> Files.readAllBytes()
class VulnRoutingCtxFiles {
    void handle(RoutingContext ctx) {
        String input = ctx.request().getParam("file");
        // ruleid: path-traversal
        Files.readAllBytes(Paths.get(input));
    }
}

// === Safe cases ===

// 4. toRealPath() sanitizer
@Path("/s1")
class SafeRealPath {
    @GET
    public Response download(@QueryParam("path") String path) {
        // ok: path-traversal
        java.nio.file.Path p = java.nio.file.Path.of(path).toRealPath();
        return null;
    }
}

// 5. getCanonicalPath() sanitizer
@Path("/s2")
class SafeCanonical {
    @GET
    public Response download(@QueryParam("path") String path) {
        // ok: path-traversal
        String safe = new File(path).getCanonicalPath();
        return null;
    }
}

// 6. Non-Quarkus context
class SafeNonQuarkus {
    void doStuff() {
        String val = "/tmp/safe.txt";
        // ok: path-traversal
        File f = new File(val);
    }
}

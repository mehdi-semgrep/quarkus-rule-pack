import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.QueryParam;
import javax.ws.rs.core.Response;
import org.jboss.resteasy.reactive.RestQuery;
import io.vertx.ext.web.RoutingContext;

// === Vulnerable cases ===

// 1. @QueryParam -> Runtime.exec()
@Path("/v1")
class VulnQueryParamExec {
    @GET
    public Response run(@QueryParam("cmd") String cmd) {
        // ruleid: command-injection
        Runtime.getRuntime().exec(cmd);
        return null;
    }
}

// 2. @RestQuery -> new ProcessBuilder()
@Path("/v2")
class VulnRestQueryPB {
    @GET
    public Response run(@RestQuery String command) {
        // ruleid: command-injection
        new ProcessBuilder(command);
        return null;
    }
}

// 3. RoutingContext -> ProcessBuilder with List.of()
class VulnRoutingCtxPBList {
    void handle(RoutingContext ctx) {
        String input = ctx.request().getParam("cmd");
        // ruleid: command-injection
        new ProcessBuilder(List.of("sh", "-c", input));
    }
}

// === Safe cases ===

// 4. Hardcoded command (no taint source)
@Path("/s1")
class SafeHardcoded {
    @GET
    public Response run(@QueryParam("id") String id) {
        int safeId = Integer.parseInt(id);
        // ok: command-injection
        Runtime.getRuntime().exec("ls -la");
        return null;
    }
}

// 5. Integer.parseInt sanitizer
@Path("/s2")
class SafeParsed {
    @GET
    public Response run(@QueryParam("pid") String pid) {
        int safePid = Integer.parseInt(pid);
        // ok: command-injection
        Runtime.getRuntime().exec("kill " + safePid);
        return null;
    }
}

// 6. Non-Quarkus context
class SafeNonQuarkus {
    void doStuff() {
        String cmd = "echo hello";
        // ok: command-injection
        Runtime.getRuntime().exec(cmd);
    }
}

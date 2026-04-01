import javax.ws.rs.*;
import java.net.*;
import java.util.*;

// Stub types
class RestClientBuilder {
    static RestClientBuilder newBuilder() { return new RestClientBuilder(); }
    RestClientBuilder baseUri(URI u) { return this; }
    RestClientBuilder baseUrl(URL u) { return this; }
}
class UriBuilder {
    static Object fromUri(String u) { return null; }
    static Object fromPath(String u) { return null; }
}
class WebClient {
    static Object create(String u) { return null; }
}

// ================================================================
// FALSE NEGATIVE PROBES (should fire)
// ================================================================

@Path("/ssrf-adv")
class SsrfRestClientAdversarial {

    // FN-1: Taint through identity wrapper
    private String passthrough(String s) { return s; }

    // ruleid: ssrf-rest-client
    @GET @Path("/fn1")
    public Object fn1_wrapperMethod(@QueryParam("url") String url) {
        String wrapped = passthrough(url);
        return URI.create(wrapped);
    }

    // FN-2: Taint through collection
    // ruleid: ssrf-rest-client
    @GET @Path("/fn2")
    public Object fn2_collectionTaint(@QueryParam("url") String url) {
        List<String> parts = new ArrayList<>();
        parts.add(url);
        return URI.create(parts.get(0));
    }

    // FN-3: Taint through ternary
    // ruleid: ssrf-rest-client
    @GET @Path("/fn3")
    public Object fn3_ternary(@QueryParam("url") String url) {
        String val = (url != null) ? url : "http://safe.example.com";
        return URI.create(val);
    }

    // FN-4: Taint through String.concat()
    // ruleid: ssrf-rest-client
    @GET @Path("/fn4")
    public Object fn4_stringConcat(@QueryParam("host") String host) {
        String fullUrl = "http://".concat(host).concat("/api");
        return URI.create(fullUrl);
    }

    // FN-5: Multi-step StringBuilder
    // ruleid: ssrf-rest-client
    @GET @Path("/fn5")
    public Object fn5_stringBuilder(@QueryParam("host") String host) {
        StringBuilder sb = new StringBuilder();
        sb.append("http://");
        sb.append(host);
        sb.append("/api");
        return URI.create(sb.toString());
    }

    // FN-6: Taint through Map
    // ruleid: ssrf-rest-client
    @GET @Path("/fn6")
    public Object fn6_mapTaint(@QueryParam("url") String url) {
        Map<String, String> m = new HashMap<>();
        m.put("target", url);
        return URI.create(m.get("target"));
    }

    // FN-7: Taint through array
    // ruleid: ssrf-rest-client
    @GET @Path("/fn7")
    public Object fn7_arrayTaint(@QueryParam("url") String url) {
        String[] args = new String[1];
        args[0] = url;
        return URI.create(args[0]);
    }

    // FN-8: @PathParam with Object type
    // ruleid: ssrf-rest-client
    @GET @Path("/fn8/{url}")
    public Object fn8_objectPathParam(@PathParam("url") Object url) {
        return URI.create("http://" + url);
    }

    // FN-9: Fully-qualified annotation
    // ruleid: ssrf-rest-client
    @GET @Path("/fn9")
    public Object fn9_fullyQualifiedAnnotation(@javax.ws.rs.QueryParam("url") String url) {
        return URI.create(url);
    }

    // FN-10: Indirect sink via helper
    private URI buildUri(String target) {
        return URI.create(target);
    }

    // ruleid: ssrf-rest-client
    @GET @Path("/fn10")
    public Object fn10_indirectSink(@QueryParam("url") String url) {
        return buildUri(url);
    }

    // FN-11: Lambda
    // ruleid: ssrf-rest-client
    @GET @Path("/fn11")
    public Object fn11_lambda(@QueryParam("url") String url) {
        java.util.function.Function<String, URI> fn = u -> URI.create(u);
        return fn.apply(url);
    }

    // FN-12: Taint through Optional
    // ruleid: ssrf-rest-client
    @GET @Path("/fn12")
    public Object fn12_optional(@QueryParam("url") String url) {
        String val = Optional.of(url).get();
        return URI.create(val);
    }

    // FN-13: Double concatenation
    // ruleid: ssrf-rest-client
    @GET @Path("/fn13")
    public Object fn13_doubleConcatenation(@QueryParam("host") String host) {
        return URI.create("http://" + host + "/api");
    }

    // FN-14: No-op cast
    // ruleid: ssrf-rest-client
    @GET @Path("/fn14")
    public Object fn14_noCast(@QueryParam("url") String url) {
        String casted = (String) url;
        return URI.create(casted);
    }

    // FN-15: new URL sink
    // ruleid: ssrf-rest-client
    @GET @Path("/fn15")
    public Object fn15_newUrl(@QueryParam("url") String url) throws Exception {
        return new URL(url);
    }

    // FN-16: UriBuilder.fromUri sink
    // ruleid: ssrf-rest-client
    @GET @Path("/fn16")
    public Object fn16_uriBuilder(@QueryParam("url") String url) {
        return UriBuilder.fromUri(url);
    }

    // FN-17: RestClientBuilder.baseUri sink
    // ruleid: ssrf-rest-client
    @GET @Path("/fn17")
    public Object fn17_restClientBuilder(@QueryParam("url") String url) {
        return RestClientBuilder.newBuilder().baseUri(URI.create(url));
    }

    // FN-18: String.format propagator
    // ruleid: ssrf-rest-client
    @GET @Path("/fn18")
    public Object fn18_stringFormat(@QueryParam("host") String host) {
        String target = String.format("http://%s/api", host);
        return URI.create(target);
    }

    // ================================================================
    // FALSE POSITIVE PROBES (should NOT fire)
    // ================================================================

    // ok: ssrf-rest-client
    @GET @Path("/fp1")
    public Object fp1_regexValidated(@QueryParam("url") String url) {
        if (!url.matches("https://allowed\\.example\\.com/.*")) throw new RuntimeException("bad");
        return URI.create(url);
    }

    // ok: ssrf-rest-client
    @GET @Path("/fp2")
    public Object fp2_noSourceAnnotation(String foo) {
        return URI.create(foo);
    }

    // ok: ssrf-rest-client
    @GET @Path("/fp3")
    public Object fp3_hardcodedString() {
        String url = "http://internal.example.com/api";
        return URI.create(url);
    }

    // ok: ssrf-rest-client
    @GET @Path("/fp4")
    public Object fp4_literalUri() {
        return URI.create("http://safe.example.com");
    }

    // ok: ssrf-rest-client
    @GET @Path("/fp5")
    public Object fp5_literalNewUrl() throws Exception {
        return new URL("http://safe.example.com");
    }

    // ok: ssrf-rest-client
    @GET @Path("/fp6")
    public Object fp6_literalConcat() {
        return URI.create("http://safe.example.com" + "/api");
    }

    // ok: ssrf-rest-client
    @GET @Path("/fp7")
    public Object fp7_integerInput(@QueryParam("port") String port) {
        int safePort = Integer.parseInt(port);
        return URI.create("http://localhost:" + safePort);
    }
}

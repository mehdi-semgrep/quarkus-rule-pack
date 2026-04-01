import javax.ws.rs.*;
import java.util.*;

// Stub types
class Template {
    Object data(String k, Object v) { return null; }
    Object data(Object v) { return null; }
}
class Templates {
    static Object render(String v) { return null; }
}
class Engine {
    Object parse(String v) { return null; }
}
class Encode {
    static String forHtml(String s) { return s; }
}
class StringEscapeUtils {
    static String escapeHtml4(String s) { return s; }
}
class HtmlSanitizer {
    static String sanitize(String s) { return s; }
}

// ================================================================
// FALSE NEGATIVE PROBES (should fire)
// ================================================================

@Path("/xss-adv")
class QuteXssAdversarial {

    Template myTemplate;
    Engine engine;

    // FN-1: Taint through identity wrapper
    private String passthrough(String s) { return s; }

    // ruleid: qute-xss-injection
    @GET @Path("/fn1")
    public Object fn1_wrapperMethod(@QueryParam("name") String name) {
        String wrapped = passthrough(name);
        return myTemplate.data("name", wrapped);
    }

    // FN-2: Taint through collection
    // ruleid: qute-xss-injection
    @GET @Path("/fn2")
    public Object fn2_collectionTaint(@QueryParam("name") String name) {
        List<String> parts = new ArrayList<>();
        parts.add(name);
        return myTemplate.data("name", parts.get(0));
    }

    // FN-3: Taint through ternary
    // ruleid: qute-xss-injection
    @GET @Path("/fn3")
    public Object fn3_ternary(@QueryParam("name") String name) {
        String val = (name != null) ? name : "default";
        return myTemplate.data("name", val);
    }

    // FN-4: Taint through String.concat()
    // ruleid: qute-xss-injection
    @GET @Path("/fn4")
    public Object fn4_stringConcat(@QueryParam("name") String name) {
        String val = "<b>".concat(name).concat("</b>");
        return myTemplate.data("name", val);
    }

    // FN-5: Multi-step StringBuilder
    // ruleid: qute-xss-injection
    @GET @Path("/fn5")
    public Object fn5_stringBuilder(@QueryParam("name") String name) {
        StringBuilder sb = new StringBuilder();
        sb.append("<b>");
        sb.append(name);
        sb.append("</b>");
        return myTemplate.data("name", sb.toString());
    }

    // FN-6: Taint through Map
    // ruleid: qute-xss-injection
    @GET @Path("/fn6")
    public Object fn6_mapTaint(@QueryParam("name") String name) {
        Map<String, String> m = new HashMap<>();
        m.put("val", name);
        return myTemplate.data("name", m.get("val"));
    }

    // FN-7: Taint through array
    // ruleid: qute-xss-injection
    @GET @Path("/fn7")
    public Object fn7_arrayTaint(@QueryParam("name") String name) {
        String[] args = new String[1];
        args[0] = name;
        return myTemplate.data("name", args[0]);
    }

    // FN-8: @PathParam with Object type
    // ruleid: qute-xss-injection
    @GET @Path("/fn8/{name}")
    public Object fn8_objectPathParam(@PathParam("name") Object name) {
        return myTemplate.data("name", name);
    }

    // FN-9: Fully-qualified annotation
    // ruleid: qute-xss-injection
    @GET @Path("/fn9")
    public Object fn9_fullyQualifiedAnnotation(@javax.ws.rs.QueryParam("name") String name) {
        return myTemplate.data("name", name);
    }

    // FN-10: Indirect sink via helper
    private Object renderTemplate(Template t, String val) {
        return t.data("content", val);
    }

    // ruleid: qute-xss-injection
    @GET @Path("/fn10")
    public Object fn10_indirectSink(@QueryParam("name") String name) {
        return renderTemplate(myTemplate, name);
    }

    // FN-11: Lambda
    // ruleid: qute-xss-injection
    @GET @Path("/fn11")
    public Object fn11_lambda(@QueryParam("name") String name) {
        java.util.function.Function<String, Object> fn = s -> myTemplate.data("name", s);
        return fn.apply(name);
    }

    // FN-12: Taint through Optional
    // ruleid: qute-xss-injection
    @GET @Path("/fn12")
    public Object fn12_optional(@QueryParam("name") String name) {
        String val = Optional.of(name).get();
        return myTemplate.data("name", val);
    }

    // FN-13: Double concatenation
    // ruleid: qute-xss-injection
    @GET @Path("/fn13")
    public Object fn13_doubleConcatenation(@QueryParam("name") String name) {
        return myTemplate.data("name", "<b>" + name + "</b>");
    }

    // FN-14: No-op cast
    // ruleid: qute-xss-injection
    @GET @Path("/fn14")
    public Object fn14_noCast(@QueryParam("name") String name) {
        String casted = (String) name;
        return myTemplate.data("name", casted);
    }

    // FN-15: engine.parse() sink
    // ruleid: qute-xss-injection
    @GET @Path("/fn15")
    public Object fn15_engineParse(@QueryParam("tmpl") String tmpl) {
        return engine.parse(tmpl);
    }

    // FN-16: String.format then sink
    // ruleid: qute-xss-injection
    @GET @Path("/fn16")
    public Object fn16_stringFormat(@QueryParam("name") String name) {
        String val = String.format("Hello %s", name);
        return myTemplate.data("greeting", val);
    }

    // ================================================================
    // FALSE POSITIVE PROBES (should NOT fire)
    // ================================================================

    // ok: qute-xss-injection
    @GET @Path("/fp1")
    public Object fp1_encodeForHtml(@QueryParam("name") String name) {
        String safe = Encode.forHtml(name);
        return myTemplate.data("name", safe);
    }

    // ok: qute-xss-injection
    @GET @Path("/fp2")
    public Object fp2_escapeHtml4(@QueryParam("name") String name) {
        String safe = StringEscapeUtils.escapeHtml4(name);
        return myTemplate.data("name", safe);
    }

    // ok: qute-xss-injection
    @GET @Path("/fp3")
    public Object fp3_noSourceAnnotation(String foo) {
        return myTemplate.data("name", foo);
    }

    // ok: qute-xss-injection
    @GET @Path("/fp4")
    public Object fp4_hardcodedString() {
        String val = "Hello World";
        return myTemplate.data("name", val);
    }

    // ok: qute-xss-injection
    @GET @Path("/fp5")
    public Object fp5_htmlSanitizer(@QueryParam("name") String name) {
        String safe = HtmlSanitizer.sanitize(name);
        return myTemplate.data("name", safe);
    }

    // ok: qute-xss-injection
    @GET @Path("/fp6")
    public Object fp6_literalConcat() {
        return myTemplate.data("name", "Hello " + "World");
    }

    // ok: qute-xss-injection
    @GET @Path("/fp7")
    public Object fp7_integerValueOf(@QueryParam("id") String id) {
        Integer safeId = Integer.valueOf(id);
        return myTemplate.data("count", safeId);
    }

    // ok: qute-xss-injection
    @GET @Path("/fp8")
    public Object fp8_regexValidated(@QueryParam("name") String name) {
        if (!name.matches("[a-zA-Z]+")) throw new RuntimeException("bad");
        return myTemplate.data("name", name);
    }
}

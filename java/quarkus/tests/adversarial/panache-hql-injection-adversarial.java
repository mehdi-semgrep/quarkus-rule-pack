import javax.ws.rs.*;
import java.util.*;

// Stub types for compilation-free analysis
class PanacheEntity {
    static Object find(String q, Object... p) { return null; }
    static Object list(String q, Object... p) { return null; }
    static Object stream(String q, Object... p) { return null; }
    static long count(String q, Object... p) { return 0; }
    static long delete(String q, Object... p) { return 0; }
    static int update(String q, Object... p) { return 0; }
}
class Sort { static Object by(String col) { return null; } }
class Parameters { static Object with(String k, Object v) { return null; } }

// ================================================================
// FALSE NEGATIVE PROBES (should fire)
// ================================================================

@Path("/panache-adv")
class PanacheHqlAdversarial {

    // FN-1: Taint through identity wrapper method
    private String passthrough(String s) { return s; }

    // ruleid: panache-hql-injection
    @GET @Path("/fn1")
    public Object fn1_wrapperMethod(@QueryParam("q") String q) {
        String wrapped = passthrough(q);
        return PanacheEntity.find("FROM User WHERE name = '" + wrapped + "'");
    }

    // FN-2: Taint through collection (list.add -> list.get)
    // ruleid: panache-hql-injection
    @GET @Path("/fn2")
    public Object fn2_collectionTaint(@QueryParam("q") String q) {
        List<String> parts = new ArrayList<>();
        parts.add(q);
        return PanacheEntity.find("FROM User WHERE name = '" + parts.get(0) + "'");
    }

    // FN-3: Taint through ternary
    // ruleid: panache-hql-injection
    @GET @Path("/fn3")
    public Object fn3_ternary(@QueryParam("q") String q) {
        String val = (q != null) ? q : "default";
        return PanacheEntity.find("FROM User WHERE name = '" + val + "'");
    }

    // FN-4: Taint through String.concat()
    // ruleid: panache-hql-injection
    @GET @Path("/fn4")
    public Object fn4_stringConcat(@QueryParam("q") String q) {
        String query = "FROM User WHERE name = '".concat(q).concat("'");
        return PanacheEntity.find(query);
    }

    // FN-5: Multi-step StringBuilder
    // ruleid: panache-hql-injection
    @GET @Path("/fn5")
    public Object fn5_stringBuilder(@QueryParam("q") String q) {
        StringBuilder sb = new StringBuilder();
        sb.append("FROM User WHERE name = '");
        sb.append(q);
        sb.append("'");
        return PanacheEntity.find(sb.toString());
    }

    // FN-6: Taint through Map
    // ruleid: panache-hql-injection
    @GET @Path("/fn6")
    public Object fn6_mapTaint(@QueryParam("q") String q) {
        Map<String, String> m = new HashMap<>();
        m.put("query", q);
        return PanacheEntity.find("FROM User WHERE name = '" + m.get("query") + "'");
    }

    // FN-7: Taint through array
    // ruleid: panache-hql-injection
    @GET @Path("/fn7")
    public Object fn7_arrayTaint(@QueryParam("q") String q) {
        String[] args = new String[1];
        args[0] = q;
        return PanacheEntity.find("FROM User WHERE name = '" + args[0] + "'");
    }

    // FN-8: @PathParam with Object type
    // ruleid: panache-hql-injection
    @GET @Path("/fn8/{id}")
    public Object fn8_objectPathParam(@PathParam("id") Object id) {
        return PanacheEntity.find("FROM User WHERE id = " + id);
    }

    // FN-9: Fully-qualified annotation
    // ruleid: panache-hql-injection
    @GET @Path("/fn9")
    public Object fn9_fullyQualifiedAnnotation(@javax.ws.rs.QueryParam("q") String q) {
        return PanacheEntity.find("FROM User WHERE name = '" + q + "'");
    }

    // FN-10: Indirect sink via helper
    private String buildQuery(String input) {
        return "FROM User WHERE name = '" + input + "'";
    }

    // ruleid: panache-hql-injection
    @GET @Path("/fn10")
    public Object fn10_indirectSink(@QueryParam("q") String q) {
        String query = buildQuery(q);
        return PanacheEntity.find(query);
    }

    // FN-11: Lambda passing tainted data
    // ruleid: panache-hql-injection
    @GET @Path("/fn11")
    public Object fn11_lambda(@QueryParam("q") String q) {
        java.util.function.Function<String, String> fn = s -> "FROM User WHERE name = '" + s + "'";
        return PanacheEntity.find(fn.apply(q));
    }

    // FN-12: Taint through Optional
    // ruleid: panache-hql-injection
    @GET @Path("/fn12")
    public Object fn12_optional(@QueryParam("q") String q) {
        String val = Optional.of(q).get();
        return PanacheEntity.find("FROM User WHERE name = '" + val + "'");
    }

    // FN-13: Double concatenation (middle piece)
    // ruleid: panache-hql-injection
    @GET @Path("/fn13")
    public Object fn13_doubleConcatenation(@QueryParam("q") String q) {
        return PanacheEntity.find("FROM User WHERE name = '" + q + "' AND active = true");
    }

    // FN-14: Taint surviving no-op cast
    // ruleid: panache-hql-injection
    @GET @Path("/fn14")
    public Object fn14_noCast(@QueryParam("q") String q) {
        String casted = (String) q;
        return PanacheEntity.find("FROM User WHERE name = '" + casted + "'");
    }

    // FN-15: Sort.by() with tainted data
    // ruleid: panache-hql-injection
    @GET @Path("/fn15")
    public Object fn15_sortBy(@QueryParam("col") String col) {
        return Sort.by(col);
    }

    // FN-16: String.format propagator
    // ruleid: panache-hql-injection
    @GET @Path("/fn16")
    public Object fn16_stringFormat(@QueryParam("q") String q) {
        String query = String.format("FROM User WHERE name = '%s'", q);
        return PanacheEntity.find(query);
    }

    // FN-17: String.valueOf propagator
    // ruleid: panache-hql-injection
    @GET @Path("/fn17")
    public Object fn17_stringValueOf(@QueryParam("q") String q) {
        String val = String.valueOf(q);
        return PanacheEntity.find("FROM User WHERE name = '" + val + "'");
    }

    // ================================================================
    // FALSE POSITIVE PROBES (should NOT fire)
    // ================================================================

    // ok: panache-hql-injection
    @GET @Path("/fp1")
    public Object fp1_regexValidated(@QueryParam("q") String q) {
        if (!q.matches("[a-zA-Z0-9]+")) throw new RuntimeException("bad input");
        return PanacheEntity.find("FROM User WHERE name = '" + q + "'");
    }

    // ok: panache-hql-injection
    @GET @Path("/fp2")
    public Object fp2_noSourceAnnotation(String foo) {
        return PanacheEntity.find("FROM User WHERE name = '" + foo + "'");
    }

    // ok: panache-hql-injection
    @GET @Path("/fp3")
    public Object fp3_hardcodedString() {
        String val = "admin";
        return PanacheEntity.find("FROM User WHERE name = '" + val + "'");
    }

    // ok: panache-hql-injection
    @GET @Path("/fp4")
    public Object fp4_enumConstraint(@QueryParam("role") String role) {
        // Enum.valueOf throws if not in enum, so effectively validated
        String safe = MyEnum.valueOf(role).name();
        return PanacheEntity.find("FROM User WHERE role = '" + safe + "'");
    }

    // ok: panache-hql-injection
    @GET @Path("/fp5")
    public Object fp5_usedAsMapKey(@QueryParam("q") String q) {
        Map<String, Object> m = new HashMap<>();
        m.put(q, "value");  // q is key, not in query
        return PanacheEntity.find("FROM User WHERE active = true");
    }

    // ok: panache-hql-injection
    @GET @Path("/fp6")
    public Object fp6_integerConversion(@QueryParam("id") String id) {
        int safeId = Integer.parseInt(id);
        return PanacheEntity.find("FROM User WHERE id = " + safeId);
    }

    // ok: panache-hql-injection
    @GET @Path("/fp7")
    public Object fp7_longConversion(@QueryParam("id") String id) {
        long safeId = Long.parseLong(id);
        return PanacheEntity.find("FROM User WHERE id = " + safeId);
    }

    // ok: panache-hql-injection
    @GET @Path("/fp8")
    public Object fp8_literalConcat() {
        return PanacheEntity.find("FROM User WHERE name = " + "'admin'");
    }

    // ok: panache-hql-injection
    @GET @Path("/fp9")
    public Object fp9_parameterizedQuery(@QueryParam("q") String q) {
        return PanacheEntity.find("FROM User WHERE name = ?1", Parameters.with("name", q));
    }

    // ok: panache-hql-injection
    @GET @Path("/fp10")
    public Object fp10_integerValueOf(@QueryParam("id") String id) {
        Integer safeId = Integer.valueOf(id);
        return PanacheEntity.find("FROM User WHERE id = " + safeId);
    }

    // ok: panache-hql-injection
    @GET @Path("/fp11")
    public Object fp11_castToInt(@QueryParam("id") String id) {
        int safeId = (int) Integer.parseInt(id);
        return PanacheEntity.find("FROM User WHERE id = " + safeId);
    }
}

enum MyEnum { ADMIN, USER, GUEST }

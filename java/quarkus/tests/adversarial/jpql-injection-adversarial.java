import javax.ws.rs.*;
import java.util.*;

// Stub types
class EntityManager {
    Object createQuery(String q) { return null; }
    Object createQuery(String q, Class c) { return null; }
    Object createNativeQuery(String q) { return null; }
    Object createNativeQuery(String q, Class c) { return null; }
}
class Session {
    Object createMutationQuery(String q) { return null; }
    Object createSelectionQuery(String q) { return null; }
    Object createSelectionQuery(String q, Class c) { return null; }
}

// ================================================================
// FALSE NEGATIVE PROBES (should fire)
// ================================================================

@Path("/jpql-adv")
class JpqlInjectionAdversarial {

    EntityManager em;
    Session session;

    // FN-1: Taint through identity wrapper
    private String passthrough(String s) { return s; }

    // ruleid: jpql-injection
    @GET @Path("/fn1")
    public Object fn1_wrapperMethod(@QueryParam("q") String q) {
        String wrapped = passthrough(q);
        return em.createQuery("SELECT u FROM User u WHERE u.name = '" + wrapped + "'");
    }

    // FN-2: Taint through collection
    // ruleid: jpql-injection
    @GET @Path("/fn2")
    public Object fn2_collectionTaint(@QueryParam("q") String q) {
        List<String> parts = new ArrayList<>();
        parts.add(q);
        return em.createQuery("SELECT u FROM User u WHERE u.name = '" + parts.get(0) + "'");
    }

    // FN-3: Taint through ternary
    // ruleid: jpql-injection
    @GET @Path("/fn3")
    public Object fn3_ternary(@QueryParam("q") String q) {
        String val = (q != null) ? q : "default";
        return em.createQuery("SELECT u FROM User u WHERE u.name = '" + val + "'");
    }

    // FN-4: Taint through String.concat()
    // ruleid: jpql-injection
    @GET @Path("/fn4")
    public Object fn4_stringConcat(@QueryParam("q") String q) {
        String query = "SELECT u FROM User u WHERE u.name = '".concat(q).concat("'");
        return em.createQuery(query);
    }

    // FN-5: Multi-step StringBuilder
    // ruleid: jpql-injection
    @GET @Path("/fn5")
    public Object fn5_stringBuilder(@QueryParam("q") String q) {
        StringBuilder sb = new StringBuilder();
        sb.append("SELECT u FROM User u WHERE u.name = '");
        sb.append(q);
        sb.append("'");
        return em.createQuery(sb.toString());
    }

    // FN-6: Taint through Map
    // ruleid: jpql-injection
    @GET @Path("/fn6")
    public Object fn6_mapTaint(@QueryParam("q") String q) {
        Map<String, String> m = new HashMap<>();
        m.put("query", q);
        return em.createQuery("SELECT u FROM User u WHERE u.name = '" + m.get("query") + "'");
    }

    // FN-7: Taint through array
    // ruleid: jpql-injection
    @GET @Path("/fn7")
    public Object fn7_arrayTaint(@QueryParam("q") String q) {
        String[] args = new String[1];
        args[0] = q;
        return em.createQuery("SELECT u FROM User u WHERE u.name = '" + args[0] + "'");
    }

    // FN-8: @PathParam with Object type
    // ruleid: jpql-injection
    @GET @Path("/fn8/{id}")
    public Object fn8_objectPathParam(@PathParam("id") Object id) {
        return em.createQuery("SELECT u FROM User u WHERE u.id = " + id);
    }

    // FN-9: Fully-qualified annotation
    // ruleid: jpql-injection
    @GET @Path("/fn9")
    public Object fn9_fullyQualifiedAnnotation(@javax.ws.rs.QueryParam("q") String q) {
        return em.createQuery("SELECT u FROM User u WHERE u.name = '" + q + "'");
    }

    // FN-10: Indirect sink via helper
    private String buildQuery(String input) {
        return "SELECT u FROM User u WHERE u.name = '" + input + "'";
    }

    // ruleid: jpql-injection
    @GET @Path("/fn10")
    public Object fn10_indirectSink(@QueryParam("q") String q) {
        String query = buildQuery(q);
        return em.createQuery(query);
    }

    // FN-11: Lambda
    // ruleid: jpql-injection
    @GET @Path("/fn11")
    public Object fn11_lambda(@QueryParam("q") String q) {
        java.util.function.Function<String, String> fn = s -> "SELECT u FROM User u WHERE u.name = '" + s + "'";
        return em.createQuery(fn.apply(q));
    }

    // FN-12: Taint through Optional
    // ruleid: jpql-injection
    @GET @Path("/fn12")
    public Object fn12_optional(@QueryParam("q") String q) {
        String val = Optional.of(q).get();
        return em.createQuery("SELECT u FROM User u WHERE u.name = '" + val + "'");
    }

    // FN-13: Double concatenation
    // ruleid: jpql-injection
    @GET @Path("/fn13")
    public Object fn13_doubleConcatenation(@QueryParam("q") String q) {
        return em.createQuery("SELECT u FROM User u WHERE u.name = '" + q + "' AND u.active = true");
    }

    // FN-14: No-op cast
    // ruleid: jpql-injection
    @GET @Path("/fn14")
    public Object fn14_noCast(@QueryParam("q") String q) {
        String casted = (String) q;
        return em.createQuery("SELECT u FROM User u WHERE u.name = '" + casted + "'");
    }

    // FN-15: createNativeQuery sink
    // ruleid: jpql-injection
    @GET @Path("/fn15")
    public Object fn15_nativeQuery(@QueryParam("q") String q) {
        return em.createNativeQuery("SELECT * FROM users WHERE name = '" + q + "'");
    }

    // FN-16: Session.createSelectionQuery sink
    // ruleid: jpql-injection
    @GET @Path("/fn16")
    public Object fn16_selectionQuery(@QueryParam("q") String q) {
        return session.createSelectionQuery("FROM User WHERE name = '" + q + "'");
    }

    // FN-17: Session.createMutationQuery sink
    // ruleid: jpql-injection
    @GET @Path("/fn17")
    public Object fn17_mutationQuery(@QueryParam("q") String q) {
        return session.createMutationQuery("DELETE FROM User WHERE name = '" + q + "'");
    }

    // FN-18: String.format propagator
    // ruleid: jpql-injection
    @GET @Path("/fn18")
    public Object fn18_stringFormat(@QueryParam("q") String q) {
        String query = String.format("SELECT u FROM User u WHERE u.name = '%s'", q);
        return em.createQuery(query);
    }

    // FN-19: @HeaderParam source
    // ruleid: jpql-injection
    @GET @Path("/fn19")
    public Object fn19_headerParam(@HeaderParam("X-Search") String search) {
        return em.createQuery("SELECT u FROM User u WHERE u.name = '" + search + "'");
    }

    // ================================================================
    // FALSE POSITIVE PROBES (should NOT fire)
    // ================================================================

    // ok: jpql-injection
    @GET @Path("/fp1")
    public Object fp1_regexValidated(@QueryParam("q") String q) {
        if (!q.matches("[a-zA-Z0-9]+")) throw new RuntimeException("bad");
        return em.createQuery("SELECT u FROM User u WHERE u.name = '" + q + "'");
    }

    // ok: jpql-injection
    @GET @Path("/fp2")
    public Object fp2_noSourceAnnotation(String foo) {
        return em.createQuery("SELECT u FROM User u WHERE u.name = '" + foo + "'");
    }

    // ok: jpql-injection
    @GET @Path("/fp3")
    public Object fp3_hardcodedString() {
        String val = "admin";
        return em.createQuery("SELECT u FROM User u WHERE u.name = '" + val + "'");
    }

    // ok: jpql-injection
    @GET @Path("/fp4")
    public Object fp4_integerParsed(@QueryParam("id") String id) {
        int safeId = Integer.parseInt(id);
        return em.createQuery("SELECT u FROM User u WHERE u.id = " + safeId);
    }

    // ok: jpql-injection
    @GET @Path("/fp5")
    public Object fp5_longParsed(@QueryParam("id") String id) {
        long safeId = Long.parseLong(id);
        return em.createQuery("SELECT u FROM User u WHERE u.id = " + safeId);
    }

    // ok: jpql-injection
    @GET @Path("/fp6")
    public Object fp6_literalConcat() {
        return em.createQuery("SELECT u FROM User u WHERE u.name = " + "'admin'");
    }

    // ok: jpql-injection
    @GET @Path("/fp7")
    public Object fp7_literalQuery() {
        return em.createQuery("SELECT u FROM User u WHERE u.active = true");
    }

    // ok: jpql-injection
    @GET @Path("/fp8")
    public Object fp8_castToInt(@QueryParam("id") String id) {
        int safeId = (int) Integer.parseInt(id);
        return em.createQuery("SELECT u FROM User u WHERE u.id = " + safeId);
    }

    // ok: jpql-injection
    @GET @Path("/fp9")
    public Object fp9_enumConstraint(@QueryParam("role") String role) {
        String safe = Role.valueOf(role).name();
        return em.createQuery("SELECT u FROM User u WHERE u.role = '" + safe + "'");
    }
}

enum Role { ADMIN, USER, GUEST }

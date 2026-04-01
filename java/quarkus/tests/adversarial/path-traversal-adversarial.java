import javax.ws.rs.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;

// ================================================================
// FALSE NEGATIVE PROBES (should fire)
// ================================================================

@Path("/path-adv")
class PathTraversalAdversarial {

    // FN-1: Taint through identity wrapper method
    private String passthrough(String s) { return s; }

    // ruleid: path-traversal
    @GET @Path("/fn1")
    public Object fn1_wrapperMethod(@QueryParam("file") String file) {
        String wrapped = passthrough(file);
        return new File(wrapped);
    }

    // FN-2: Taint through collection
    // ruleid: path-traversal
    @GET @Path("/fn2")
    public Object fn2_collectionTaint(@QueryParam("file") String file) {
        List<String> parts = new ArrayList<>();
        parts.add(file);
        return new File(parts.get(0));
    }

    // FN-3: Taint through ternary
    // ruleid: path-traversal
    @GET @Path("/fn3")
    public Object fn3_ternary(@QueryParam("file") String file) {
        String val = (file != null) ? file : "default.txt";
        return new File(val);
    }

    // FN-4: Taint through String.concat()
    // ruleid: path-traversal
    @GET @Path("/fn4")
    public Object fn4_stringConcat(@QueryParam("file") String file) {
        String path = "/uploads/".concat(file);
        return new File(path);
    }

    // FN-5: Multi-step StringBuilder
    // ruleid: path-traversal
    @GET @Path("/fn5")
    public Object fn5_stringBuilder(@QueryParam("file") String file) {
        StringBuilder sb = new StringBuilder();
        sb.append("/uploads/");
        sb.append(file);
        return new File(sb.toString());
    }

    // FN-6: Taint through Map
    // ruleid: path-traversal
    @GET @Path("/fn6")
    public Object fn6_mapTaint(@QueryParam("file") String file) {
        Map<String, String> m = new HashMap<>();
        m.put("path", file);
        return new File(m.get("path"));
    }

    // FN-7: Taint through array
    // ruleid: path-traversal
    @GET @Path("/fn7")
    public Object fn7_arrayTaint(@QueryParam("file") String file) {
        String[] args = new String[1];
        args[0] = file;
        return new File(args[0]);
    }

    // FN-8: @PathParam with Object type
    // ruleid: path-traversal
    @GET @Path("/fn8/{file}")
    public Object fn8_objectPathParam(@PathParam("file") Object file) {
        return new File("/uploads/" + file);
    }

    // FN-9: Fully-qualified annotation
    // ruleid: path-traversal
    @GET @Path("/fn9")
    public Object fn9_fullyQualifiedAnnotation(@javax.ws.rs.QueryParam("file") String file) {
        return new File(file);
    }

    // FN-10: Indirect sink via helper
    private File resolveFile(String name) {
        return new File("/uploads/" + name);
    }

    // ruleid: path-traversal
    @GET @Path("/fn10")
    public Object fn10_indirectSink(@QueryParam("file") String file) {
        return resolveFile(file);
    }

    // FN-11: Lambda
    // ruleid: path-traversal
    @GET @Path("/fn11")
    public Object fn11_lambda(@QueryParam("file") String file) {
        java.util.function.Function<String, File> fn = f -> new File("/uploads/" + f);
        return fn.apply(file);
    }

    // FN-12: Taint through Optional
    // ruleid: path-traversal
    @GET @Path("/fn12")
    public Object fn12_optional(@QueryParam("file") String file) {
        String val = Optional.of(file).get();
        return new File(val);
    }

    // FN-13: Double concatenation
    // ruleid: path-traversal
    @GET @Path("/fn13")
    public Object fn13_doubleConcatenation(@QueryParam("file") String file) {
        return new File("/uploads/" + file + ".txt");
    }

    // FN-14: No-op cast
    // ruleid: path-traversal
    @GET @Path("/fn14")
    public Object fn14_noCast(@QueryParam("file") String file) {
        String casted = (String) file;
        return new File(casted);
    }

    // FN-15: Paths.get sink
    // ruleid: path-traversal
    @GET @Path("/fn15")
    public Object fn15_pathsGet(@QueryParam("file") String file) {
        return Paths.get(file);
    }

    // FN-16: Files.readAllBytes sink
    // ruleid: path-traversal
    @GET @Path("/fn16")
    public Object fn16_filesRead(@QueryParam("file") String file) throws Exception {
        return Files.readAllBytes(Path.of(file));
    }

    // FN-17: String.format propagator to File sink
    // ruleid: path-traversal
    @GET @Path("/fn17")
    public Object fn17_stringFormat(@QueryParam("file") String file) {
        String path = String.format("/uploads/%s", file);
        return new File(path);
    }

    // FN-18: new FileInputStream sink
    // ruleid: path-traversal
    @GET @Path("/fn18")
    public Object fn18_fileInputStream(@QueryParam("file") String file) throws Exception {
        return new FileInputStream(file);
    }

    // FN-19: new FileOutputStream sink
    // ruleid: path-traversal
    @GET @Path("/fn19")
    public Object fn19_fileOutputStream(@QueryParam("file") String file) throws Exception {
        return new FileOutputStream(file);
    }

    // ================================================================
    // FALSE POSITIVE PROBES (should NOT fire)
    // ================================================================

    // ok: path-traversal
    @GET @Path("/fp1")
    public Object fp1_regexValidated(@QueryParam("file") String file) {
        if (!file.matches("[a-zA-Z0-9_]+\\.txt")) throw new RuntimeException("bad");
        return new File("/uploads/" + file);
    }

    // ok: path-traversal
    @GET @Path("/fp2")
    public Object fp2_noSourceAnnotation(String foo) {
        return new File(foo);
    }

    // ok: path-traversal
    @GET @Path("/fp3")
    public Object fp3_hardcodedString() {
        String path = "/uploads/readme.txt";
        return new File(path);
    }

    // ok: path-traversal
    @GET @Path("/fp4")
    public Object fp4_toRealPathSanitized(@QueryParam("file") String file) throws Exception {
        Path p = Path.of("/uploads/" + file).toRealPath();
        return p;
    }

    // ok: path-traversal
    @GET @Path("/fp5")
    public Object fp5_getCanonicalPath(@QueryParam("file") String file) throws Exception {
        File f = new File("/uploads/" + file);
        String canonical = f.getCanonicalPath();
        return new File(canonical);
    }

    // ok: path-traversal
    @GET @Path("/fp6")
    public Object fp6_normalizeSanitized(@QueryParam("file") String file) {
        Path p = Path.of("/uploads/" + file).normalize();
        return p;
    }

    // ok: path-traversal
    @GET @Path("/fp7")
    public Object fp7_literalConcat() {
        return new File("/uploads/" + "readme.txt");
    }

    // ok: path-traversal
    @GET @Path("/fp8")
    public Object fp8_integerInput(@QueryParam("id") String id) {
        int safeId = Integer.parseInt(id);
        return new File("/uploads/" + safeId + ".txt");
    }

    // ok: path-traversal
    @GET @Path("/fp9")
    public Object fp9_enumConstraint(@QueryParam("type") String type) {
        String safe = FileType.valueOf(type).name();
        return new File("/uploads/" + safe + ".txt");
    }
}

enum FileType { TEXT, PDF, IMAGE }

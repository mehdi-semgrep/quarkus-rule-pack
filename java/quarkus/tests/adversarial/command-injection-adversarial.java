import javax.ws.rs.*;
import java.util.*;

// ================================================================
// FALSE NEGATIVE PROBES (should fire)
// ================================================================

@Path("/cmd-adv")
class CommandInjectionAdversarial {

    // FN-1: Taint through identity wrapper
    private String passthrough(String s) { return s; }

    // ruleid: command-injection
    @GET @Path("/fn1")
    public Object fn1_wrapperMethod(@QueryParam("cmd") String cmd) {
        String wrapped = passthrough(cmd);
        return Runtime.getRuntime().exec(wrapped);
    }

    // FN-2: Taint through collection
    // ruleid: command-injection
    @GET @Path("/fn2")
    public Object fn2_collectionTaint(@QueryParam("cmd") String cmd) {
        List<String> parts = new ArrayList<>();
        parts.add(cmd);
        return Runtime.getRuntime().exec(parts.get(0));
    }

    // FN-3: Taint through ternary
    // ruleid: command-injection
    @GET @Path("/fn3")
    public Object fn3_ternary(@QueryParam("cmd") String cmd) {
        String val = (cmd != null) ? cmd : "echo hello";
        return Runtime.getRuntime().exec(val);
    }

    // FN-4: Taint through String.concat()
    // ruleid: command-injection
    @GET @Path("/fn4")
    public Object fn4_stringConcat(@QueryParam("arg") String arg) {
        String command = "ls ".concat(arg);
        return Runtime.getRuntime().exec(command);
    }

    // FN-5: Multi-step StringBuilder
    // ruleid: command-injection
    @GET @Path("/fn5")
    public Object fn5_stringBuilder(@QueryParam("arg") String arg) {
        StringBuilder sb = new StringBuilder();
        sb.append("ls ");
        sb.append(arg);
        return Runtime.getRuntime().exec(sb.toString());
    }

    // FN-6: Taint through Map
    // ruleid: command-injection
    @GET @Path("/fn6")
    public Object fn6_mapTaint(@QueryParam("cmd") String cmd) {
        Map<String, String> m = new HashMap<>();
        m.put("command", cmd);
        return Runtime.getRuntime().exec(m.get("command"));
    }

    // FN-7: Taint through array
    // ruleid: command-injection
    @GET @Path("/fn7")
    public Object fn7_arrayTaint(@QueryParam("cmd") String cmd) {
        String[] args = new String[1];
        args[0] = cmd;
        return Runtime.getRuntime().exec(args[0]);
    }

    // FN-8: @PathParam with Object type
    // ruleid: command-injection
    @GET @Path("/fn8/{cmd}")
    public Object fn8_objectPathParam(@PathParam("cmd") Object cmd) {
        return Runtime.getRuntime().exec("echo " + cmd);
    }

    // FN-9: Fully-qualified annotation
    // ruleid: command-injection
    @GET @Path("/fn9")
    public Object fn9_fullyQualifiedAnnotation(@javax.ws.rs.QueryParam("cmd") String cmd) {
        return Runtime.getRuntime().exec(cmd);
    }

    // FN-10: Indirect sink via helper
    private Process executeCommand(String command) throws Exception {
        return Runtime.getRuntime().exec(command);
    }

    // ruleid: command-injection
    @GET @Path("/fn10")
    public Object fn10_indirectSink(@QueryParam("cmd") String cmd) throws Exception {
        return executeCommand(cmd);
    }

    // FN-11: Lambda
    // ruleid: command-injection
    @GET @Path("/fn11")
    public Object fn11_lambda(@QueryParam("cmd") String cmd) {
        java.util.function.Function<String, Object> fn = c -> Runtime.getRuntime().exec(c);
        return fn.apply(cmd);
    }

    // FN-12: Taint through Optional
    // ruleid: command-injection
    @GET @Path("/fn12")
    public Object fn12_optional(@QueryParam("cmd") String cmd) {
        String val = Optional.of(cmd).get();
        return Runtime.getRuntime().exec(val);
    }

    // FN-13: Double concatenation
    // ruleid: command-injection
    @GET @Path("/fn13")
    public Object fn13_doubleConcatenation(@QueryParam("arg") String arg) {
        return Runtime.getRuntime().exec("ls " + arg + " -la");
    }

    // FN-14: No-op cast
    // ruleid: command-injection
    @GET @Path("/fn14")
    public Object fn14_noCast(@QueryParam("cmd") String cmd) {
        String casted = (String) cmd;
        return Runtime.getRuntime().exec(casted);
    }

    // FN-15: ProcessBuilder sink
    // ruleid: command-injection
    @GET @Path("/fn15")
    public Object fn15_processBuilder(@QueryParam("cmd") String cmd) {
        return new ProcessBuilder(cmd);
    }

    // FN-16: ProcessBuilder with List.of sink
    // ruleid: command-injection
    @GET @Path("/fn16")
    public Object fn16_processBuilderListOf(@QueryParam("arg") String arg) {
        return new ProcessBuilder(List.of("ls", arg));
    }

    // FN-17: String.format propagator
    // ruleid: command-injection
    @GET @Path("/fn17")
    public Object fn17_stringFormat(@QueryParam("arg") String arg) {
        String command = String.format("ls %s", arg);
        return Runtime.getRuntime().exec(command);
    }

    // FN-18: List.add propagator to ProcessBuilder
    // ruleid: command-injection
    @GET @Path("/fn18")
    public Object fn18_listAddPropagator(@QueryParam("arg") String arg) {
        List<String> cmds = new ArrayList<>();
        cmds.add("ls");
        cmds.add(arg);
        return new ProcessBuilder(cmds);
    }

    // ================================================================
    // FALSE POSITIVE PROBES (should NOT fire)
    // ================================================================

    // ok: command-injection
    @GET @Path("/fp1")
    public Object fp1_regexValidated(@QueryParam("cmd") String cmd) {
        if (!cmd.matches("[a-zA-Z0-9]+")) throw new RuntimeException("bad");
        return Runtime.getRuntime().exec(cmd);
    }

    // ok: command-injection
    @GET @Path("/fp2")
    public Object fp2_noSourceAnnotation(String foo) {
        return Runtime.getRuntime().exec(foo);
    }

    // ok: command-injection
    @GET @Path("/fp3")
    public Object fp3_hardcodedString() {
        String cmd = "echo hello";
        return Runtime.getRuntime().exec(cmd);
    }

    // ok: command-injection
    @GET @Path("/fp4")
    public Object fp4_integerParsed(@QueryParam("count") String count) {
        int safe = Integer.parseInt(count);
        return Runtime.getRuntime().exec("echo " + safe);
    }

    // ok: command-injection
    @GET @Path("/fp5")
    public Object fp5_literalConcat() {
        return Runtime.getRuntime().exec("echo " + "hello");
    }

    // ok: command-injection
    @GET @Path("/fp6")
    public Object fp6_enumConstraint(@QueryParam("action") String action) {
        String safe = Action.valueOf(action).name();
        return Runtime.getRuntime().exec(safe);
    }
}

enum Action { START, STOP, RESTART }

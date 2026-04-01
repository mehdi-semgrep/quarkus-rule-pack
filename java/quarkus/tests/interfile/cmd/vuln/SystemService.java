package interfile.cmd.vuln;

import javax.enterprise.context.ApplicationScoped;

@ApplicationScoped
public class SystemService {

    // Sink: tainted host flows into Runtime.exec()
    public Object runDiagnostic(String target) {
        String cmd = "ping -c 1 " + target;
        return Runtime.getRuntime().exec(cmd);
    }

    // Sink: tainted input flows into ProcessBuilder via List
    public Object runScript(String scriptArg) {
        ProcessBuilder pb = new ProcessBuilder("bash", "-c", scriptArg);
        return pb.start();
    }
}

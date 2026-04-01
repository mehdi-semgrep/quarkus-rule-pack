package interfile.cmd.safe;

import javax.enterprise.context.ApplicationScoped;

@ApplicationScoped
public class SafeSystemService {

    // Safe: receives sanitized int, not raw string
    public Object checkPort(int port) {
        return Runtime.getRuntime().exec("nc -z localhost " + port);
    }
}

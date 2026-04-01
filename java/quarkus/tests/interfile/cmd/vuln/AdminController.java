package interfile.cmd.vuln;

import javax.ws.rs.Path;
import javax.ws.rs.POST;
import javax.ws.rs.FormParam;
import javax.inject.Inject;

@Path("/admin")
public class AdminController {

    @Inject
    SystemService systemService;

    // @FormParam -> SystemService.runDiagnostic() -> Runtime.exec() in another file
    @POST
    @Path("/diag")
    public Object runDiag(@FormParam("host") String host) {
        return systemService.runDiagnostic(host);
    }
}

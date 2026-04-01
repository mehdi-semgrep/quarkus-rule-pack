package interfile.cmd.safe;

import javax.ws.rs.Path;
import javax.ws.rs.POST;
import javax.ws.rs.FormParam;
import javax.inject.Inject;

@Path("/safe-admin")
public class SafeAdminController {

    @Inject
    SafeSystemService systemService;

    // Safe: only numeric port passed to command
    @POST
    @Path("/diag")
    public Object runDiag(@FormParam("port") String port) {
        int safePort = Integer.parseInt(port);
        return systemService.checkPort(safePort);
    }
}

package interfile.jpql.safe;

import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.QueryParam;
import javax.inject.Inject;

@Path("/safe-users")
public class SafeUserController {

    @Inject
    SafeUserDao userDao;

    // Safe: dao uses parameterized query
    @GET
    public Object search(@QueryParam("name") String name) {
        return userDao.searchUsers(name);
    }
}

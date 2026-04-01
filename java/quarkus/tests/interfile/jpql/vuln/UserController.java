package interfile.jpql.vuln;

import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.QueryParam;
import javax.inject.Inject;
import org.jboss.resteasy.reactive.RestQuery;

@Path("/users")
public class UserController {

    @Inject
    UserDao userDao;

    // @QueryParam -> UserDao.searchUsers() -> em.createQuery() in another file
    @GET
    public Object search(@QueryParam("name") String name) {
        return userDao.searchUsers(name);
    }

    // @RestQuery -> UserDao via String.format propagation
    @GET
    @Path("/native")
    public Object nativeSearch(@RestQuery String filter) {
        String query = String.format("SELECT * FROM users WHERE %s", filter);
        return userDao.runNativeQuery(query);
    }
}

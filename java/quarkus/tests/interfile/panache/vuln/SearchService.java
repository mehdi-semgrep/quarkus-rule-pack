package interfile.panache.vuln;

import javax.enterprise.context.ApplicationScoped;
import javax.inject.Inject;

@ApplicationScoped
public class SearchService {

    @Inject
    UserRepository userRepository;

    // 2-hop sink: receives tainted 'name' from controller
    public Object findByName(String name) {
        return Person.find("name = " + name);
    }

    // 3-hop pass-through: forwards tainted data to repository
    public Object deepSearch(String term) {
        return userRepository.search(term);
    }
}

package com.taskflow.server.services;

import com.taskflow.server.model.User;
import com.taskflow.server.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import java.util.Optional;

@Service
public class UserService {
    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    private void validatePassword(String password){
        if(password == null || password.isEmpty()){
            throw new IllegalArgumentException("Password cannont be empty");
        }
        else if(password.length() < 8){
            throw new IllegalArgumentException("Password must be at least 8 characters long");
        }
        else if(!password.matches(".*[A-Z].*")){
            throw new IllegalArgumentException("Password must contain at least one uppercase letter");
        }
        else if(!password.matches(".*[0-9].*")){
            throw new IllegalArgumentException("Password must contain at least one number");
        }
        else if(!password.matches(".*[!@#$%&*()_+=|<>?{}\\\\[\\\\]~-].*")){
            throw new IllegalArgumentException("Password must have at least one special character");
        }
    }

    public User registerUser(String firstName, String lastName, String email, String password){
        //check if email already exists
        if(userRepository.findByEmail(email).isPresent()){
            throw new IllegalArgumentException("Email already in use");
        }
        //validate the password then hash the password
        validatePassword(password);
        String hashedPassword = passwordEncoder.encode(password);

        //create a new user
        User newUser = new User(firstName, lastName, email, hashedPassword);
        return userRepository.save(newUser);
    }

    public User loginUser(String email, String password){
        //checks if user doesn't exist
        Optional<User> user = userRepository.findByEmail(email);

        if(user.isEmpty()){
            throw new IllegalArgumentException("Invalid email or password");
        }
        //checks the password
        else if(!passwordEncoder.matches(password, user.get().getPassword())){
            throw new IllegalArgumentException("Invalid email or password");
        }

        return user.get();
    }

}
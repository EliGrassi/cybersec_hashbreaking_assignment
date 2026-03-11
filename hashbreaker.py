import sys
import hashlib
import time
import os
import itertools
from multiprocessing import Pool, cpu_count
import math

hashlist_file = sys.argv[1]
wordlist_file = sys.argv[2]
output_file = sys.argv[3]



#Example command to run the code: 
#Hash list to crack - plaintext list to try with - output file to store results
#python3 hashbreaker.py hashed_passwords.txt 10million.txt passwords.txt


#GLOBAL VARIABLES #################################################
total_found_passwords = 0

#the most number of cpus that can be utilized
max_cpus = 12

#how long each core can spend on an assigned task before returning to move on to the next type of hash/write to file
max_time = 60 * 40

#How long the program can run in total
max_computing_time = 3600 * 24 * 2

#Prevent recomputing hashes of indicies that we've already checked
checked_indicies = []

#determine if it computes a lookup table of hashes to passwords or not. doing this can use a lot of memory if you have a large password list

conserve_memory = False

#Control what type of hashes the program attempts to crack when creating tasks #############################

crack_easy = False

crack_medium = False

crack_hard_one = False

crack_hard_two = True


#### CHUNK FILE SIZE ############This lets us read large wordlist files in small portions ###################


word_count = 5000
index_into_file = 0



#############################################################################################################

total_time = time.time()


#Dict of functions for hashing plaintext
hashing_functions_dict = {"md5": hashlib.md5, "sha256": hashlib.sha256, "sha512": hashlib.sha512}

hashlist = None




#function for getting n lines from our word file at given offset
def read_wanted_lines(word_file, start_line, wanted_lines):
    words = []
    with open(word_file, 'r', encoding='utf-8') as file:
        for line in itertools.islice(file, start_line, start_line + wanted_lines):
            words.append(line.strip())
    return words

#Open our hashlist and wordlist files and save them in memory
with open(hashlist_file, 'r',  encoding='utf-8') as file:
    hashlist = file.read()





wordlist_array = read_wanted_lines(wordlist_file, index_into_file, word_count)
hashlist_array = hashlist.split("\n")

#free hashlist and wordlist, since they arent needed anymore
hashlist = None


#Fetch answers we already have if we have an existing output file
solved_list = None
if os.path.exists(output_file):
    with open(output_file, 'r', encoding='utf-8') as file:
        solved_list = file.read()

answers_array = ['\n'] * len(hashlist_array)
answers_array[len(answers_array)-1] = ' '

#Create our array to store answers. fill in values if we have an existing solved list from passed file
if solved_list != None:
    answers_array = solved_list.split('\n')
    for i in range(len(answers_array)):
        if answers_array[i] == "":
            answers_array[i] = "\n"
        else:
            answers_array[i] = answers_array[i]+"\n"

#free solved list since it isnt needed anymore
solved_list = None


#function to write our current answer list to the output file for saving results
def write_to_file(answers_array):
    with open(output_file, 'w',  encoding='utf-8') as file:
        for answer in answers_array:
            file.write(answer)



#dictonairy that maps a hash to its plaintext, based on the hashing algorithm it was made with.
hash_to_word_dict = {"md5": {}, "sha256": {}, "sha512": {}}


if conserve_memory == False:

    #hash everything in our word list and make the above dict of hash to plaintext. useful for cracking passwords with no salting or hashing rounds
    for word in wordlist_array:
        for key in hashing_functions_dict:
            generated_hash = hashing_functions_dict[key](word.encode()).hexdigest()
            hash_to_word_dict[key][generated_hash] = word



#seperate our list of hashes into their components that describe how they were made. store what index each hash was at in our input file for writing the output later
for i in range(len(hashlist_array)):
    hashlist_array[i] = hashlist_array[i].split("$")
    hashlist_array[i].append(i)






#sort our hashes into 3 different arrays based on difficulty of cracking

#easy is just hashed
easy_hash_array = []
#medium is hashed and salted
medium_hash_array = []
#hard is hashed and salted with several rounds of hashing
hard_hash_array = []
#This will later be cut in half to differentiate between number of hashing rounds. 
#half is not a great way of doing it, but it works as a quick way to divide up the problem


for hash_information in hashlist_array:
    if len(hash_information) == 3:
        easy_hash_array.append(hash_information)
    elif len(hash_information) == 4:
        medium_hash_array.append(hash_information)
    elif len(hash_information) == 5:
        rounds = int(hash_information[1].removeprefix("rounds="))
        hash_information[1] = rounds
        hard_hash_array.append(hash_information)


#sort our hard hash array by the number of rounds each hash needs so we can sort by difficulty
hard_hash_array = sorted(hard_hash_array, key=lambda x: x[1])

hard_hash_array_one = []
hard_hash_array_two = []


for hash in hard_hash_array:
    if hash[1] <= 1000:
        hard_hash_array_one.append(hash)
    else:
        hard_hash_array_two.append(hash)



#function for cracking a provided array of hash info
def crack_function(hashlist_array_info):
    global hash_to_word_dict
    global wordlist_array
    global answers_array
    global max_time
    global checked_indicies
    print("Starting crack attempts task")

    found_answers = []
    failed_indicies = []

    start = time.time()
    found_passwords = 0
    for i in range(len(hashlist_array_info)):
        



        if found_passwords >= 10000 or time.time() - start > max_time:
            break
        hash_information = hashlist_array_info[i]
        hash_index = hash_information[-1] 
        if answers_array[hash_index] != "\n":
            continue
        #Skip hashes we already have a solution to

        if hash_index in checked_indicies:
            continue
        #Skip hashes we've already failed during cracking (not in given word list)


        cracked_current_hash = False
        #Keep track of if we've gotten this one 

        #CASE FOR ONLY HASHING
        if len(hash_information) == 3:
            if conserve_memory == False:
                for hash in hash_to_word_dict[hash_information[0]].keys():
                    if hash == hash_information[1]:
                        found_passwords += 1
                        cracked_current_hash = True
                        found_answers.append((hash_index, hash_to_word_dict[hash_information[0]][hash] + '\n'))
                        break
            else:
                hash = hash_information[1]
                func = hashing_functions_dict[hash_information[0]]
                for word in wordlist_array:
                    result = func(word.encode()).hexdigest()
                    if result == hash:
                        found_passwords += 1
                        cracked_current_hash = True
                        found_answers.append((hash_index, word+"\n"))
                        break

        #CASE FOR HASHING + SALTING
        elif len(hash_information) == 4:
            hash = hash_information[2]
            salt = hash_information[1]
            func = hashing_functions_dict[hash_information[0]]
            for word in wordlist_array:
                result = func((salt + word).encode()).hexdigest()
                if result == hash:
                    found_passwords += 1
                    cracked_current_hash = True
                    found_answers.append((hash_index, word+"\n"))
                    break
        #CASE FOR HASHING + SALTING  + ROUNDS

        elif len(hash_information) == 5:
            hash = hash_information[3]
            salt = hash_information[2]
            rounds = hash_information[1]
            func = hashing_functions_dict[hash_information[0]]
            print("attempting to crack password with "+str(rounds)+" rounds of hashing")
            for word in wordlist_array:
                if time.time() - start > max_time:
                    cracked_current_hash = True
                    #NOTE we did not actually crack the current hash. this is to prevent a potentially crackable hash being added to the do not try list
                    break
                result = func((salt + word).encode()).hexdigest()
                for j in range(rounds-1):
                    result = func(result.encode()).hexdigest()
                if result == hash:
                    found_passwords += 1
                    cracked_current_hash = True
                    found_answers.append((hash_index, word+"\n"))
                    break
        
        #make note of if we cracked the current word, dont check index next time if we failed
        if cracked_current_hash == False:
            failed_indicies.append(hash_index)

    return found_answers, found_passwords, failed_indicies


results_easy = []
results_med = []
results_hard_one = []
results_hard_two = []



#This is were the big loop begins for cracking functions. make note of our start time.
big_time_check = time.time()

N = min(cpu_count(), max_cpus)
print("CPU Count: " + str(cpu_count())+", Using: "+str(N))

def chunk(arr, chunk_size):
    sub_array_list = []
    elements_per_list = math.ceil(len(arr)/chunk_size)
    new_list = []
    for item in arr:
        if len(new_list) < elements_per_list:
            new_list.append(item)
        else:
            sub_array_list.append(new_list)
            new_list = [item]
    if len(new_list) > 0:
        sub_array_list.append(new_list)
    return sub_array_list


def chunk_rounds(arr, chunk_size):
    sub_array_list = [[] for _ in range(chunk_size)]
    sub_array_count = [0 for _ in range(chunk_size)]

 
    for item in reversed(arr):
        smallest_count = None
        smallest_index = None
        for i in range(len(sub_array_count)):
            if smallest_count == None or sub_array_count[i] < smallest_count:
                smallest_count = sub_array_count[i]
                smallest_index = i
        
        sub_array_list[smallest_index].append(item)
        sub_array_count[smallest_index] += item[1]

    for sub_array in sub_array_list:
        sub_array.reverse()
    return sub_array_list


easy_hash_array = chunk(easy_hash_array, N)
medium_hash_array = chunk(medium_hash_array, N)
hard_hash_array_one = chunk_rounds(hard_hash_array_one, N)
hard_hash_array_two = chunk_rounds(hard_hash_array_two, N)

if __name__ == "__main__":
    while total_found_passwords < 1000000 and time.time() - big_time_check < max_computing_time:
        print("pooling starting")

        all_new_answers = []

        past_failed = len(checked_indicies)

        with Pool(N) as pool:



            if crack_easy:
                print("easy starting")
             
                results_easy = pool.map(crack_function, easy_hash_array)
                print("easy done")

                for result in results_easy:
                    total_found_passwords += result[1]
                    for new_answers in result[0]:
                        all_new_answers.append(new_answers)
                    for failed_index in result[2]:
                        checked_indicies.append(failed_index)
                results_easy = []
                
            if crack_medium:
                print("starting med")
             
                results_med = pool.map(crack_function, medium_hash_array)
                print("med done")

                for result in results_med:
                    total_found_passwords += result[1]
                    for new_answers in result[0]:
                        all_new_answers.append(new_answers)
                    for failed_index in result[2]:
                        checked_indicies.append(failed_index)
                results_med = []

            if crack_hard_one:
                print("starting hard one")
         
                results_hard_one = pool.map(crack_function, hard_hash_array_one)
                print("hard one done")

                for result in results_hard_one:
                    total_found_passwords += result[1]
                    for new_answers in result[0]:   
                        all_new_answers.append(new_answers)
                    for failed_index in result[2]:
                        checked_indicies.append(failed_index)
                results_hard_one = []
            
            if crack_hard_two:
                print("starting hard two")
       
                results_hard_two = pool.map(crack_function, hard_hash_array_two)
                print("hard two done")

                for result in results_hard_two:
                    total_found_passwords += result[1]
                    for new_answers in result[0]:   
                        all_new_answers.append(new_answers)
                    for failed_index in result[2]:
                        checked_indicies.append(failed_index)
                results_hard_two = []


        for answer in all_new_answers:
            answers_array[answer[0]] = answer[1]

        #how many new failures are there?
        new_failed = len(checked_indicies) - past_failed
    
        #If we've found new answers or have at least failed new indicies, write what we have and keep going
        if len(all_new_answers) > 0 or new_failed != 0:
            write_to_file(answers_array)
            print("Loop done - total found passwords so far:" + str(total_found_passwords))
            print("total failed passwords so far this wordlist:" + str(len(checked_indicies)))
            print("index into words being checked: "+str(index_into_file))

        #If we havent, that means were doing nothing on this loop. lets fix that
        else:
            #If the length of our wordlist is smaller than our word count, that means we've reached
            #the end of our wordlist file, and have checked every word we have access to. break and end
            if len(wordlist_array) < word_count:
                print("All words checked.")
                break
            else:
               #if we havent, increment how far into the file were reading by our word count, and read again to a new word list
                print("Loading more words to check. . .")
                index_into_file += word_count
                checked_indicies = []
                wordlist_array = read_wanted_lines(wordlist_file, index_into_file, word_count)

                if conserve_memory == False:
                    hash_to_word_dict = {"md5": {}, "sha256": {}, "sha512": {}}
                    #hash everything in our word list and make the above dict of hash to plaintext. useful for cracking passwords with no salting or hashing rounds
                    for word in wordlist_array:
                        for key in hashing_functions_dict:
                            generated_hash = hashing_functions_dict[key](word.encode()).hexdigest()
                            hash_to_word_dict[key][generated_hash] = word


    print("program finished after "+ str(time.time() - total_time) +" seconds")
    print("program has finished executing with "+str(total_found_passwords)+" new passwords found")
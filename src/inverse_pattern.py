import Levenshtein
import itertools
import difflib

def sub_idx(indexes, name, token='$'):
    for i in indexes:
        name = name[:i] + f'{token}' + name[i+1:]
    return name

def get_indexes(ops):
        return [idx[1] for idx in ops]

# Take in a list of filenames and convert applicable names to a jx expression. 
def inverse_pattern_jx_expr(filenames):
    # make groups of at least 80% similar files
    groups = {}
    for f1 in filenames:
        if f1 not in groups:
            groups[f1] = []
        else:
            continue

        f1_compat = f1

        # some heuristics:
        # - for the first implementation we will not attempt file names of different lengths.
        # - If the file names are different lengths we probably don't want to group them unless
        #   the difference is numerical like "file1" and "file10"
        # - Otherwise the files are probably different categorically and it would be confusing to read
        
        first_index = None
        for f2 in filenames:
            if f1 != f2:
                # ignore different lengths for now
                if len(f1) != len(f2):
                    continue

                # e_distance = Levenshtein.distance(f1, f2)
                edit_ops = Levenshtein.editops(f1, f2)
                e_distance = len(edit_ops)

                # f1_compat = difflib.SequenceMatcher(None, f1, f2).find_longest_match(0, len(f1), 0, len(f2))
                # f1_compat = f1[f1_compat.a:f1_compat.a+f1_compat.size]

                # if more than 20% different ignore
                if e_distance > 1: #len(f1) // 8:
                    continue

                if first_index is None:
                    first_index = get_indexes(edit_ops)[0]
                else:
                    if get_indexes(edit_ops)[0] != first_index:
                        continue

                groups[f1].append(f2)
                groups[f2] = None

        # print(f1_compat)
    # remove keys that have been grouped elsewhere        
    groups = {k: v for k, v in groups.items() if v != None}

    # add the files who are not described by expression
    file_constants = []

    expressions = []
    expr_varmap = {}

    # print("Groups:")
    # for k in groups:
    #     print(f"{k}")
    # exit()

    # find the expression for each file group
    for k in groups:
        #try:
            if len(groups[k]) == 0:
                file_constants.append(k)
                continue
            # abc12
            # abc13
            test_pair = (k, groups[k][0])

            ops = Levenshtein.editops(*test_pair)
            edit_distance = len(ops)
            indexes = get_indexes(ops)
            # 1, 4
            
            replaced_at_idx = {}
            for idx in indexes:
                replaced_at_idx[idx] = [k[idx]]
            # 4, 2

            test_string = sub_idx(indexes, k)
            # abc1$

            non_matches = 0
            for v in groups[k][0:]:
                #print(f"Test string: {test_string}, comparing to {v}")
                # get the chars from string v at each index scheduled for replacement
                for idx in indexes:
                    replaced_at_idx[idx].append(v[idx])

                # test the next filename with the same edits. If it doesn't work add to the ops    
                test_v = sub_idx(get_indexes(ops), v)
                if test_string != test_v:
                    ops += Levenshtein.editops(test_string, test_v)
                    indexes = get_indexes(ops)
                    for idx in indexes:
                        tidx = test_string[idx]
                        vidx = test_v[idx]
                        if idx not in replaced_at_idx:
                            replaced_at_idx[idx] = [tidx, vidx]
                        else:
                            replaced_at_idx[idx] += [tidx, vidx]
                    test_string = sub_idx(get_indexes(ops), test_string)
                    non_matches += 1
            
            #print("Iterations:", non_matches + 1) # plus initial
            
            chars_added = 0
            varmap = {}
            replaced_at_idx = dict(sorted(replaced_at_idx.items())) # sort by index

            # # merge sequential indexes and create a combination set of values
            # key_list = list(replaced_at_idx.keys())
            # print(test_string)
            # for idx in key_list:
            #     if idx in replaced_at_idx:
            #         if idx + 1 in replaced_at_idx:
            #             # merge the two indexes
            #             combinations = list(itertools.product(replaced_at_idx[idx], replaced_at_idx[idx + 1]))
            #             for c in combinations:
            #                 replaced_at_idx[idx].append(''.join(c))
            #             replaced_at_idx[idx + 1] = replaced_at_idx[idx]
            #             test_string = sub_idx([idx + 1], test_string, token=' ') # remove the next character from the test string since it is now merged
            # print("replaced_at_idx:", replaced_at_idx )

            

            for idx, values in replaced_at_idx.items():
                values = values
                #values.discard('$') # discard the token itself if it is in the values
                v = [list(v) for g, v in itertools.groupby(values, lambda x: x.isdigit())]
                #print(set(values))
                def makevarname():
                    import string
                    return f"{string.ascii_lowercase[chars_added % 26]}"

                # print(test_string)
                # print(idx)
                # print(v)
                minmax = (v[0][0], v[0][-1])
                varname = makevarname()
                test_string = sub_idx([idx+chars_added], test_string, token=f"{{{varname}}}")
                v[0].sort()

                varmap[varname] = v[0] #minmax
                chars_added += len(varname) + 1 # account for the change in length of the string

        

            expr_varmap[test_string] = varmap
            expressions.append(test_string)

            #print(replaced_at_idx.keys())
        # except Exception as e:
        #     print(f"Error processing group with key {k} and value {groups[k][0]}: {e}")
        #     file_constants.append(k)
        #     file_constants += groups[k]
        #     continue

    

    return file_constants, expressions, expr_varmap



if __name__ == "__main__":
    import sys
    input_file = sys.argv[1]
    with open(input_file, 'r') as f:
        filenames = f.read().splitlines()

    filenames = [f.strip() for f in filenames]
    filenames = [f.strip('",') for f in filenames]
    
    file_constants, expressions, expr_varmap = inverse_pattern_jx_expr(filenames)
    print("File constants:")
    for fc in file_constants:
        print(fc)
    print("\nExpressions:")
    for expr in expressions:
        print(expr)
        print("Variable map:", expr_varmap[expr])


            